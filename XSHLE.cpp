#include <iostream>
#include <Windows.h>
#include <fstream>
#include <filesystem>
#include <string>
#include <vector>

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
			bool is_ordinal = IMAGE_SNAP_BY_ORDINAL64(original_thunk->u1.Ordinal);

			if (!is_ordinal)
			{
				auto import_by_name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(image_base + original_thunk->u1.AddressOfData);
				
				if (library)
				{
					FARPROC function_addr = GetProcAddress(library, import_by_name->Name);
					std::printf("found: %s!%s | 0x%x\n", library_name, import_by_name->Name, function_addr);
				}
				else
				{
					std::printf("not implemented: %s!%s\n", library_name, import_by_name->Name);
				}
			}
			else
			{

			}

			original_thunk++;
		}

		image_desc++;
	}

	return 0;
}