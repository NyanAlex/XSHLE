#include <iostream>
#include <Windows.h>
#include <fstream>
#include <filesystem>
#include <unordered_map>
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <thread>

#include "xmem.h"
#include "tls.h"

struct memory_state
{
	uint64_t total_memory;
	uint64_t used_memory;

public:
	memory_state()
	{
		total_memory = 8ULL * 1024 * 1024 * 1024;
		used_memory = 0;
	}

	uint64_t get_available_memory()
	{
		if (used_memory >= total_memory)
			return 0;

		return total_memory - used_memory;
	}
};
struct console_data
{
	std::unordered_map<std::string, FARPROC> hle_functions{};
	memory_state guest_memory;

public:
	console_data()
	{
		guest_memory = memory_state();
	}

	void register_hle_functions()
	{
		hle_functions = std::unordered_map<std::string, FARPROC>{
			{"xmem.dll!XMemAlloc", (FARPROC)&XMemAlloc},
			{"xmem.dll!XMemFree", (FARPROC)&XMemFree},
			{"xmem.dll!XMemVirtualAlloc", (FARPROC)&XMemVirtualAlloc}
		};
	}

	FARPROC get_hle_function(std::string key) const
	{
		auto it = hle_functions.find(key);

		if (it == hle_functions.end())
			return nullptr;

		return it->second;
	}
};

std::vector<char> read_master(std::string path)
{
	std::ifstream master_exe(path, std::ios_base::binary);
	size_t master_size = std::filesystem::file_size(path);
	std::vector<char> master_data(master_size);
	if (master_exe)
	{
		master_exe.read(master_data.data(), master_size);
		master_exe.close();
	}
	return master_data;
}

int main(int argc, char* argv[])
{
	if (argc < 2) return 1;

	console_data console{};
	console.register_hle_functions();

	std::printf("reading master\n");
	std::vector<char> master_data = read_master(argv[1]);

	std::printf("parsing dos header\n");
	auto dos_header = reinterpret_cast<const IMAGE_DOS_HEADER*>(master_data.data());
	
	std::printf("parsing nt headers\n");
	auto nt_headers = reinterpret_cast<const IMAGE_NT_HEADERS64*>(master_data.data() + dos_header->e_lfanew);

	std::printf("allocating memory\n");
	uint8_t* image_base = (uint8_t*)VirtualAlloc((void*)nt_headers->OptionalHeader.ImageBase, nt_headers->OptionalHeader.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
	memcpy(image_base, master_data.data(), nt_headers->OptionalHeader.SizeOfHeaders);

	std::printf("copying sections\n");
	auto section = IMAGE_FIRST_SECTION(nt_headers);
	for (int x = 0; x < nt_headers->FileHeader.NumberOfSections; x++)
	{
		if (section[x].SizeOfRawData > 0)
		{
			memcpy(image_base + section[x].VirtualAddress, master_data.data() + section[x].PointerToRawData, section[x].SizeOfRawData);
			std::printf("section %.8s copied\n", section[x].Name);
		}
	}

	std::printf("parsing imports\n");
	auto import_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	auto image_desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image_base + import_dir.VirtualAddress);
	while (image_desc->Name != 0)
	{
		char* library_name = reinterpret_cast<char*>(image_base + image_desc->Name);
		HMODULE library = LoadLibraryA(library_name);

		auto original_thunk = reinterpret_cast<PIMAGE_THUNK_DATA64>(image_base + image_desc->OriginalFirstThunk);
		auto first_thunk = reinterpret_cast<PIMAGE_THUNK_DATA64>(image_base + image_desc->FirstThunk);

		while (original_thunk->u1.AddressOfData != 0)
		{
			FARPROC function_addr = NULL;
			std::string function_name = "";
			std::string function_key = "";

			bool is_ordinal = IMAGE_SNAP_BY_ORDINAL64(original_thunk->u1.Ordinal);

			if (!is_ordinal)
			{
				auto import_by_name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(image_base + original_thunk->u1.AddressOfData);
				function_name = import_by_name->Name;

				if(library)
					function_addr = GetProcAddress(library, function_name.c_str());
			}
			else
			{
				auto ordinal = IMAGE_ORDINAL64(original_thunk->u1.Ordinal);
				function_name = std::format("Ordinal_{}", ordinal);

				if (library)
					function_addr = GetProcAddress(library, MAKEINTRESOURCEA(ordinal));
			}

			if (!function_addr)
			{
				function_key = std::format("{}!{}", library_name, function_name);
				function_addr = console.get_hle_function(function_key);
			}

			if (function_addr)
			{
				first_thunk->u1.Function = (ULONGLONG)function_addr;
			}

			original_thunk++;
			first_thunk++;
		}

		image_desc++;
	}

	std::printf("parsing tls\n");
	auto tls_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
	auto tls_desc = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(image_base + tls_dir.VirtualAddress);

	auto image_va = nt_headers->OptionalHeader.ImageBase;
	auto image_size = nt_headers->OptionalHeader.SizeOfImage;

	auto start_data = tls_desc->StartAddressOfRawData;
	auto end_data = tls_desc->EndAddressOfRawData;

	auto raw_size = end_data - start_data;
	auto total_size = raw_size + tls_desc->SizeOfZeroFill;

	auto tls_template = image_base + (start_data - image_va);
	auto* tls_data = current_tls_data();

	std::printf("copying tls\n");
	std::memcpy(tls_data, tls_template, raw_size);
	std::memset(tls_data + raw_size, 0, tls_desc->SizeOfZeroFill);

	std::printf("getting tls index address\n");

	auto index_va = tls_desc->AddressOfIndex;
	auto index_rva = index_va - image_va;

	auto tls_index_ptr = reinterpret_cast<DWORD*>(image_base + index_rva);

	std::printf("tls index: %lu\n", _tls_index);
	std::printf("tls data: %p\n", (void*)tls_data);

	return 0;
}