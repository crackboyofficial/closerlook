#pragma once

// Hashes the executable behind every running process and checks it
// against the hashes.txt malware database.
class ProcessScanner {
public:
	void run();
};
