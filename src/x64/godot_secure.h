#pragma once

#include "x64/image.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

// Godot-Secure (https://github.com/KnifeXRage/Godot-Secure) patches the engine so that the
// AES/Camellia key is derived at runtime as f(script_encryption_key[i], TOKEN[i]), with a random
// per-build f, and replaces the "GDPC"/"GDEC" magics with random tags.
struct GodotSecureInfo {
    bool version_marker = false;              // "(With Godot Secure)" in the engine name
    std::optional<uint32_t> pack_magic;       // tag compared in the pack-opening function
    std::optional<uint32_t> encrypted_magic;  // tag compared in FileAccessEncrypted::open_and_parse

    uint64_t token_va = 0;
    std::optional<std::array<uint8_t, 32>> token;
    std::optional<std::array<uint8_t, 32>> effective_key; // the key the cipher is actually given
    std::string formula;                      // derivation as compiled, e.g. "(token[i] | key[i])"
    std::string cipher;                       // "AES-256" or "Camellia-256"

    bool detected() const;
};

std::string magic_to_string(uint32_t magic);

// `pack_site_va` is any address inside the function that opened the key anchor
// (PackedSourcePCK::try_open_pack; 0 if unknown, the custom pack magic is then not
// reported); `key` is the 32-byte script_encryption_key. Uses the image's code and
// read-only data sections.
GodotSecureInfo analyze_godot_secure(const Image& pe, uint64_t pack_site_va,
                                     std::span<const uint8_t, 32> key);
