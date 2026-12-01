#include "primitive_roots.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>

int main(int argc, char* argv[]) {
    try {
        const char* filename = argc == 2 ? argv[1] : "roots.txt";

        std::ofstream output(filename);
        if (!output) {
            throw std::runtime_error("cannot open output file");
        }

        std::uint64_t count = 0;

        for (std::uint32_t mod = 2; mod <= 100000; ++mod) {
            const auto roots = crypto::PrimitiveRoots::FindPrimitiveRoots(mod);
            count += roots.size();

            output << mod << ':';
            for (const auto root : roots) {
                output << ' ' << root;
            }
            output << '\n';
            if (!output) {
                throw std::runtime_error("failed to write roots");
            }

            if (mod % 10000 == 0) {
                std::cout << "Processed " << mod << " / 100000" << std::endl;
            }
        }

        output.close();

        if (!output) {
            throw std::runtime_error("failed to close output file");
        }

        std::cout << "Saved " << count << " roots for 99999 moduls to " << filename << '\n';
    } catch (const std::exception& error) {
        std::cerr << "Demo: " << error.what() << '\n';
        return 1;
    }
}
