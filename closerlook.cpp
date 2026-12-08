#include "logo.hpp"
#include "MalwareScanner.hpp"

int main() {
	Logo::Printlogo();
	CloserLookScanner scanner;
	scanner.run();
	return 0;
}
