#pragma once

#include "x64/image.h"

// Finds the Godot encryption key in an x86-64 image and prints the report.
// Returns the exit code: 0 found, 3 required sections missing, 4 key not found,
// 5 Godot-Secure build whose effective key couldn't be recovered.
int scan_x64_image(const Image& image);
