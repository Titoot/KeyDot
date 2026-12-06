#include "keydot/elf_scanner.h"
#include "common/mapped_file.h"
#include "common/timer.h"
#include "common/utils.h"
#include "elf/elf_image.h"
#include "x64/key_scanner.h"

#include <iostream>
#include <memory>

int scan_elf_file(const std::string& path) {
    MappedFile mapped_file(path);
    if (!mapped_file.is_valid()) {
        return 1; // MappedFile constructor already printed the error
    }

    std::string error;
    std::unique_ptr<ElfImage> elf;
    {
        Timer parse_timer("ElfImage::parse");
        elf = ElfImage::parse(mapped_file.get_data(), error);
    }
    if (!elf) {
        std::cerr << "Error: Unsupported ELF: " << error << std::endl;
        return 2;
    }
    if (!elf->code_section() || !elf->rodata_section()) {
        std::cerr << "Error: Required sections .text/.rodata not found." << std::endl;
        return 3;
    }
    return scan_x64_image(*elf);
}
