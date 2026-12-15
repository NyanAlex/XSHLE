#pragma once
#include "Windows.h"
#include <cstdint>

struct vmem_config
{
	uint32_t unknown_00;
	uint32_t value_04;
	uint8_t unknown_08[24];
};

inline HRESULT WINAPI D3D12ConfigureVirtualMemoryX(vmem_config* config)
{
	if (!config) return E_INVALIDARG;

	if (config->value_04 == 3 || config->value_04 == 4) return S_OK;

	return E_NOTIMPL;
}