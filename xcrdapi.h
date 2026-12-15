#pragma once
#include <Windows.h>
#include <cstdint>
#include <vector>

struct storage_factory : IUnknown
{
    std::vector<uint8_t> staging_buffer;

    virtual HRESULT WINAPI set_staging_buffer_size(UINT32 size)
    {
        staging_buffer.resize(size);
        return S_OK;
    }
};