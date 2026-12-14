#pragma once
#include <thread>
#include <intrin.h>

constexpr size_t tls_capacity = 64 * 1024;

// tls sections
#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
#pragma section(".CRT$XLA", read)
#pragma section(".CRT$XLZ", read)
#pragma section(".rdata$T", read)

extern "C"
{
	__declspec(allocate(".tls")) alignas(64) uint8_t tls_storage[tls_capacity]{};
	__declspec(allocate(".tls$ZZZ")) uint8_t tls_end {};
	DWORD _tls_index = 0;
	__declspec(allocate(".CRT$XLA")) PIMAGE_TLS_CALLBACK __xl_a = nullptr;
	__declspec(allocate(".CRT$XLZ")) PIMAGE_TLS_CALLBACK __xl_z = nullptr;
    // tls directory
    __declspec(allocate(".rdata$T"))
        extern const IMAGE_TLS_DIRECTORY64 _tls_used = {
            (ULONGLONG)tls_storage,
            (ULONGLONG)&tls_end,
            (ULONGLONG)&_tls_index,
            (ULONGLONG)(&__xl_a + 1),
            0,
            0
    };
}

#pragma comment(linker, "/include:_tls_used")
#pragma comment(linker, "/include:__xl_z")

uint8_t* current_tls_data()
{
    auto blocks = reinterpret_cast<uint8_t**>(__readgsqword(0x58));

    return blocks[_tls_index];
}