#include "check.h"

// Runs every registered test, or only the one named on the command line.
int main(int argc, char** argv) {
    int ran = 0;
    for (const auto& t : test_registry()) {
        if (argc > 1 && std::string(argv[1]) != t.name) continue;
        const int before = test_failures();
        t.fn();
        ++ran;
        std::cout << (test_failures() == before ? "[PASS] " : "[FAIL] ") << t.name << "\n";
    }
    std::cout << ran << " tests, " << test_failures() << " failed checks\n";
    return (ran > 0 && test_failures() == 0) ? 0 : 1;
}
