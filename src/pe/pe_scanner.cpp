#include "keydot/pe_scanner.h"
#include "common/mapped_file.h"
#include "common/timer.h"
#include "common/utils.h"
#include "pe/pe_image.h"
#include "x64/key_scanner.h"

#include <iostream>
#include <memory>

int scan_pe_file(const std::string& path) {
    MappedFile mapped_file(path);
    if (!mapped_file.is_valid()) {
        return 1; // MappedFile constructor already printed the error
    }

    std::unique_ptr<PEImage> pe;
    {
        Timer pe_parse_timer("PEImage::parse");
        pe = PEImage::parse(mapped_file.get_data());
    }
    if (!pe || !pe->is_pe64()) {
        std::cerr << "Error: Not a valid PE32+ (x64) image." << std::endl;
        return 2;
    }
    DBG("[PE] ImageBase=0x", std::hex, pe->get_image_base(), std::dec);
    DBG("[PE] Section count: ", pe->get_sections().size());

    if (!pe->get_section(".text") || !pe->get_section(".rdata") || !pe->get_section(".data")) {
        std::cerr << "Error: Required sections .text/.rdata/.data not found." << std::endl;
        return 3;
    }
    return scan_x64_image(*pe);
}
