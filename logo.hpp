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
			R"(                                   .-')      ('-.  _  .-')                                            .-. .-')",
			R"(                                  ( OO ).  _(  OO)( \( -O )                                           \  ( OO ))",
			R"(   .-----. ,--.      .-'),-----. (_)---\_)(,------.,------.        ,--.      .-'),-----.  .-'),-----. ,--. ,--.)",
			R"(  '  .--./ |  |.-') ( OO'  .-.  '/    _ |  |  .---'|   /`. '       |  |.-') ( OO'  .-.  '( OO'  .-.  '|  .'   /)",
			R"(  |  |('-. |  | OO )/   |  | |  |\  :` `.  |  |    |  /  | |       |  | OO )/   |  | |  |/   |  | |  ||      /,) ",
            R"( /_) |OO  )|  |`-' |\_) |  |\|  | '..`''.)(|  '--. |  |_.' |       |  |`-' |\_) |  |\|  |\_) |  |\|  ||     ' _))",
			R"( ||  |`-'|(|  '---.'  \ |  | |  |.-._)   \ |  .--' |  .  '.'      (|  '---.'  \ |  | |  |  \ |  | |  ||  .   \)",
			R"((_'  '--'\ |      |    `'  '-'  '\       / |  `---.|  |\  \        |      |    `'  '-'  '   `'  '-'  '|  |\   \)",
			R"(   `-----' `------'      `-----'  `-----'  `------'`--' '--'       `------'      `-----'      `-----' `--' '--')"
		};
		
		const char* gradient[] = {
			"\033[96m", "\033[96m", "\033[36m",
			"\033[94m", "\033[94m", "\033[34m",
			"\033[95m", "\033[95m", "\033[35m"
		};
		
		std::cout << "\n";
		for (size_t i = 0; i < lines.size(); ++i) {
			std::cout << gradient[i] << lines[i] << "\033[0m\n" << std::flush;
			Sleep(45);
		}
		
		const std::string tag = "                                                                                                  by Crackboy:)";
		std::cout << "\033[92m";
		for (char c : tag) {
			std::cout << c << std::flush;
			Sleep(10);
		}
		std::cout << "\033[0m\n\n";
	}
};
