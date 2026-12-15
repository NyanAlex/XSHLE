#pragma once

#include <Windows.h>
#include <cstdint>
#include <malloc.h>
#include <mutex>
#include <new>
#include <unordered_map>

#pragma comment(lib, "OneCore.lib")

namespace xmem
{
	inline std::unordered_map<void*, SIZE_T> allocated_mem;
	inline std::mutex allocation_lock;
}

inline void* WINAPI XMemAlloc(SIZE_T size, uint64_t attributes)
{
	if (!size)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return nullptr;
	}

	const unsigned exponent = static_cast<unsigned>((attributes >> 24) & 0x1f);
	const SIZE_T alignment = exponent ? (SIZE_T{1} << exponent) : 16;
	const SIZE_T overhead = alignment + sizeof(void*);
	if (size > _HEAP_MAXREQ - overhead)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return nullptr;
	}

	void* address = _aligned_malloc(size, alignment);
	if (!address)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return nullptr;
	}

	try
	{
		std::lock_guard guard(xmem::allocation_lock);
		xmem::allocated_mem.emplace(address, size);
	}
	catch (const std::bad_alloc&)
	{
		_aligned_free(address);
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return nullptr;
	}
	return address;
}

inline void WINAPI XMemFree(void* address, uint64_t /*attributes*/)
{
	if (!address) return;

	std::lock_guard guard(xmem::allocation_lock);
	auto it = xmem::allocated_mem.find(address);
	if (it == xmem::allocated_mem.end())
	{
		SetLastError(ERROR_INVALID_ADDRESS);
		return;
	}

	_aligned_free(address);
	xmem::allocated_mem.erase(it);
}

inline void* WINAPI XMemVirtualAlloc(void* address, SIZE_T size, DWORD allocation_type, DWORD attributes, DWORD protection)
{
	if (!size)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return nullptr;
	}

	constexpr DWORD xbox_reserve = 0x20402000;
	constexpr DWORD xbox_commit = 0x20401000;
	constexpr DWORD xbox_allocate = 0x20003000;
	constexpr DWORD placeholder = MEM_RESERVE | MEM_RESERVE_PLACEHOLDER;

	if ((allocation_type == placeholder && attributes == 7 && protection == PAGE_NOACCESS) ||
		(allocation_type == xbox_reserve && attributes == 0x21 && protection == PAGE_READWRITE) ||
		(allocation_type == xbox_reserve && attributes == 0x23 && protection == 0x2004))
	{
		return VirtualAlloc2(GetCurrentProcess(), address, size, placeholder, PAGE_NOACCESS, nullptr, 0);
	}
	if (allocation_type == xbox_reserve && attributes == 3 && protection == 0x801)
		return VirtualAlloc(address, size, MEM_RESERVE, PAGE_NOACCESS);

	if (allocation_type == xbox_commit && attributes == 0x283 && protection == 0x42404)
	{
		DWORD type = address ? MEM_COMMIT : MEM_RESERVE | MEM_COMMIT;
		return VirtualAlloc(address, size, type, PAGE_READWRITE);
	}

	if (!address && allocation_type == 0x20403000 &&
		attributes == 0x181 && protection == PAGE_READWRITE)
	{
		return VirtualAlloc(nullptr, size,
			MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
	}

	if (allocation_type == xbox_allocate &&
		((attributes == 0x183 && protection == 0x22004) ||
		 (attributes == 0x283 && protection == 0x2404)))
		return VirtualAlloc(address, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

	if (attributes == 0 && (allocation_type & 0x20400000u) == 0)
		return VirtualAlloc(address, size, allocation_type, protection);

	SetLastError(ERROR_NOT_SUPPORTED);
	return nullptr;
}
