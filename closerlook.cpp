#include <iostream>
#include <string>

#include "logo.hpp"
#include "MalwareScanner.hpp"
#include "PersistenceAudit.hpp"
#include "ProcessScanner.hpp"

int main() {
	Logo::Printlogo();
	
	while (true) {
		std::cout << "\033[93m=====================[ CloserLook ]=====================\033[0m\n"
		<< "  [1] Malware Scanner\n"
		<< "  [2] Startup / Persistence Audit\n"
		<< "  [3] Running Process Scan\n"
		<< "  [0] Exit\n"
		<< "Select module: ";
		
		std::string choice;
		std::getline(std::cin, choice);
		
		if (choice == "1") {
			CloserLookScanner scanner;
			scanner.run();
		} else if (choice == "2") {
			PersistenceAudit audit;
			audit.run();
		} else if (choice == "3") {
			ProcessScanner procs;
			procs.run();
		} else if (choice == "0") {
			break;
		} else {
			std::cout << "\033[91m[!] Invalid option. Choose 0-3.\033[0m\n";
		}
	}
	return 0;
}
