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

#include "xcrdapi.h"
#include "d3d12_xs.h"
#include "xmem.h"

#include "tls.h"

enum console_type
{
	SERIES_S,
	SERIES_X
};

struct memory_state
{
	uint64_t total_memory;
	uint64_t used_memory;

public:
	memory_state()
	{
		total_memory = 10ULL * 1024 * 1024 * 1024;
		used_memory = 0;
	}

	memory_state(console_type type)
	{
		total_memory = 0;

		switch (type)
		{
		case SERIES_S:
			total_memory = 10ULL * 1024 * 1024 * 1024;
			break;
		case SERIES_X:
			total_memory = 16ULL * 1024 * 1024 * 1024;
			break;
		}

		used_memory = 0;
	}

	uint64_t get_available_memory()
	{
		if (used_memory >= total_memory)
			return 0;

		return total_memory - used_memory;
	}
};

struct console_profile
{
	memory_state memory;

public:
	console_profile()
	{
		memory = memory_state();
	}

	console_profile(console_type type)
	{
		memory = memory_state(type);
	}
};

std::unordered_map<std::string, void*> hle_functions = {
			{"xmem.dll!XMemAlloc", &XMemAlloc},
			{"xmem.dll!XMemFree", &XMemFree},
			{"xmem.dll!XMemVirtualAlloc", &XMemVirtualAlloc},
			{"d3d12_xs.dll!D3D12ConfigureVirtualMemoryX", &D3D12ConfigureVirtualMemoryX}
};

FARPROC get_hle_function(std::string key)
{
	auto it = hle_functions.find(key);

	if (it == hle_functions.end())
		return nullptr;

	return (FARPROC)it->second;
}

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

	console_profile console(SERIES_S);

	printf("reading master\n");
	std::vector<char> master_data = read_master(argv[1]);

	printf("parsing dos header\n");
	auto dos_header = reinterpret_cast<const IMAGE_DOS_HEADER*>(master_data.data());
	
	printf("parsing nt headers\n");
	auto nt_headers = reinterpret_cast<const IMAGE_NT_HEADERS64*>(master_data.data() + dos_header->e_lfanew);

	printf("allocating memory\n");
	uint8_t* image_base = (uint8_t*)VirtualAlloc((void*)nt_headers->OptionalHeader.ImageBase, nt_headers->OptionalHeader.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
	memcpy(image_base, master_data.data(), nt_headers->OptionalHeader.SizeOfHeaders);

	printf("copying sections\n");
	auto section = IMAGE_FIRST_SECTION(nt_headers);
	for (int x = 0; x < nt_headers->FileHeader.NumberOfSections; x++)
	{
		if (section[x].SizeOfRawData > 0)
		{
			bool e = section[x].Characteristics & IMAGE_SCN_MEM_EXECUTE;
			bool w = section[x].Characteristics & IMAGE_SCN_MEM_WRITE;
			bool r = section[x].Characteristics & IMAGE_SCN_MEM_READ;
			
			std::string section_access = std::format("{}{}{}", e ? "E" : "-", w ? "W" : "-", r ? "R" : "-");
			DWORD access_type = PAGE_NOACCESS;

			if (r)
				access_type = PAGE_READONLY;

			if (w)
				access_type = PAGE_READWRITE;

			if (e)
				access_type = PAGE_EXECUTE;

			if (r && e)
				access_type = PAGE_EXECUTE_READ;

			if (w && e)
				access_type = PAGE_EXECUTE_READWRITE;

			auto dest_addr = image_base + section[x].VirtualAddress;
			size_t raw_data_size = section[x].SizeOfRawData;

			memcpy(dest_addr, master_data.data() + section[x].PointerToRawData, raw_data_size);
			
			DWORD old_protect;
			VirtualProtect(dest_addr, raw_data_size, access_type, &old_protect);

			printf("%.8s %s\n", section[x].Name, section_access.c_str());
		}
	}

	printf("parsing imports\n");
	auto import_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	auto image_desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image_base + import_dir.VirtualAddress);
	
	std::vector<std::string> missing_keys;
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
				function_addr = get_hle_function(function_key);
			}

			if (function_addr)
			{
				DWORD old_protect = 0;
				VirtualProtect(&first_thunk->u1.Function, sizeof(function_addr), PAGE_READWRITE, &old_protect);

				first_thunk->u1.Function = (ULONGLONG)function_addr;

				VirtualProtect(&first_thunk->u1.Function, sizeof(function_addr), old_protect, &old_protect);
			}
			else
			{
				missing_keys.push_back(function_key);
			}

			original_thunk++;
			first_thunk++;
		}

		image_desc++;
	}
	printf("missing imports: %zu\n", missing_keys.size());

	printf("parsing tls\n");
	auto tls_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
	auto tls_desc = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(image_base + tls_dir.VirtualAddress);

	auto image_va = nt_headers->OptionalHeader.ImageBase;
	auto image_size = nt_headers->OptionalHeader.SizeOfImage;

	auto start_data = tls_desc->StartAddressOfRawData;
	auto end_data = tls_desc->EndAddressOfRawData;

	if (end_data < start_data || start_data < image_va || end_data > image_va+image_size)
	{
		printf("out of range!\n");
		return 1;
	}

	auto raw_size = end_data - start_data;
	auto total_size = raw_size + tls_desc->SizeOfZeroFill;
	
	if (total_size > tls_capacity) 
	{
		printf("total size > tls_capacity!\n");
		return 1;
	}

	auto tls_template = image_base + (start_data - image_va);
	auto* tls_data = current_tls_data();

	memcpy(tls_data, tls_template, raw_size);
	memset(tls_data + raw_size, 0, tls_desc->SizeOfZeroFill);

	auto index_va = tls_desc->AddressOfIndex;
	auto index_rva = index_va - image_va;

	auto tls_index_ptr = reinterpret_cast<DWORD*>(image_base + index_rva);

	// binding game tls
	*tls_index_ptr = _tls_index;

	printf("XSHLE tls index: %lu\n", _tls_index);
	printf("game tls index: %lu\n", *tls_index_ptr);
	printf("tls data: %p\n", (void*)tls_data);

	std::vector<DWORD> tls_callbacks;
	auto table_va = tls_desc->AddressOfCallBacks;
	if (table_va)
	{
		auto offset = table_va - image_va;
		while (true)
		{
			uint64_t callback_va = 0;

			if (offset > image_size || image_size - offset < sizeof(callback_va))
				return 1;

			memcpy(&callback_va, image_base + offset, sizeof(callback_va));

			if (!callback_va)
				break;

			if (callback_va < image_va || callback_va - image_va >= image_size)
				return 1;

			tls_callbacks.push_back(static_cast<DWORD>(callback_va - image_va));
			offset += sizeof(callback_va);
		}
	}
	else
	{
		printf("table va wasnt found\n");
	}

	for (DWORD callback_rva : tls_callbacks)
	{
		auto callback = reinterpret_cast<PIMAGE_TLS_CALLBACK>(image_base + callback_rva);
		callback(image_base, DLL_PROCESS_ATTACH, nullptr);
	}

	auto entry_rva = nt_headers->OptionalHeader.AddressOfEntryPoint;
	auto entry_point = reinterpret_cast<int(*)()>(image_base + entry_rva);

	return entry_point();
}