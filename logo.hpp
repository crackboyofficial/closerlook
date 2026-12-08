#pragma once

#include <windows.h>
#include <iostream>
#include <string>
#include <vector>

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

class Logo {
public:
	static void enable_colors() {
		// Needed so the block characters display correctly
		SetConsoleOutputCP(CP_UTF8);
		
		HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
		if (hOut == INVALID_HANDLE_VALUE) return;
		DWORD mode = 0;
		if (GetConsoleMode(hOut, &mode)) {
			SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
		}
	}
	
	static void Printlogo() {
		enable_colors();
		
		const std::vector<std::string> lines = {
			R"( ██████╗██╗      ██████╗ ███████╗███████╗██████╗ )",
			R"(██╔════╝██║     ██╔═══██╗██╔════╝██╔════╝██╔══██╗)",
			R"(██║     ██║     ██║   ██║███████╗█████╗  ██████╔╝)",
			R"(██║     ██║     ██║   ██║╚════██║██╔══╝  ██╔══██╗)",
			R"(╚██████╗███████╗╚██████╔╝███████║███████╗██║  ██║)",
			R"( ╚═════╝╚══════╝ ╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝)",
			R"()",
			R"(██╗      ██████╗  ██████╗ ██╗  ██╗)",
			R"(██║     ██╔═══██╗██╔═══██╗██║ ██╔╝)",
			R"(██║     ██║   ██║██║   ██║█████╔╝ )",
			R"(██║     ██║   ██║██║   ██║██╔═██╗ )",
			R"(███████╗╚██████╔╝╚██████╔╝██║  ██╗)",
			R"(╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝)"
		};
		
		const char* gradient[] = {
			"\033[96m", "\033[96m", "\033[96m",
			"\033[36m", "\033[36m", "\033[36m",
			"\033[0m",
			"\033[94m", "\033[94m", "\033[94m",
			"\033[95m", "\033[95m", "\033[95m"
		};
		
		std::cout << "\n";
		for (size_t i = 0; i < lines.size(); ++i) {
			std::cout << gradient[i] << lines[i] << "\033[0m\n" << std::flush;
			Sleep(45);
		}
		
		const std::string tag = "                         by Crackboy :)";
		std::cout << "\033[92m";
		for (char c : tag) {
			std::cout << c << std::flush;
			Sleep(10);
		}
		std::cout << "\033[0m\n\n";
	}
};
