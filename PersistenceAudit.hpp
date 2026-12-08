#pragma once

// Checks everything that launches automatically (registry Run keys, Startup
// folders, services, scheduled tasks) against the hashes.txt malware database.
class PersistenceAudit {
public:
	void run();
};
