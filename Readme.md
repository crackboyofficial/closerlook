
```text
                                   .-')      ('-.  _  .-')                                            .-. .-')   
                                  ( OO ).  _(  OO)( \( -O )                                           \  ( OO )  
   .-----. ,--.      .-'),-----. (_)---\_)(,------.,------.        ,--.      .-'),-----.  .-'),-----. ,--. ,--.  
  '  .--./ |  |.-') ( OO'  .-.  '/    _ |  |  .---'|   /`. '       |  |.-') ( OO'  .-.  '( OO'  .-.  '|  .'   /  
  |  |('-. |  | OO )/   |  | |  |\  :` `.  |  |    |  /  | |       |  | OO )/   |  | |  |/   |  | |  ||      /,  
 /_) |OO  )|  |`-' |\_) |  |\|  | '..`''.)(|  '--. |  |_.' |       |  |`-' |\_) |  |\|  |\_) |  |\|  ||     ' _) 
 ||  |`-'|(|  '---.'  \ |  | |  |.-._)   \ |  .--' |  .  '.'      (|  '---.'  \ |  | |  |  \ |  | |  ||  .   \   
(_'  '--'\ |      |    `'  '-'  '\       / |  `---.|  |\  \        |      |    `'  '-'  '   `'  '-'  '|  |\   \  
   `-----' `------'      `-----'  `-----'  `------'`--' '--'       `------'      `-----'      `-----' `--' '--'  

```

A lightweight Windows C++ CLI tool for checking binary file hashes (SHA-256, SHA-1, MD5) against [MalwareBazaar](https://bazaar.abuse.ch/). Built as a side security project to help protect my systems—feel free to use it too.

## Features

* Queries `https://mb-api.abuse.ch/api/v1/` using Windows's built-in **WinHTTP** (no third-party C++ libraries required).
* Supports **SHA-256**, **SHA-1**, and **MD5** hashes via CLI arguments or interactive prompt.
* Saves your free `Auth-Key` locally in `%USERPROFILE%\.closerlook_key` (or reads `MB_AUTH_KEY` from the environment).
* Displays malware family, file type, original filename, and MalwareBazaar sample URL when flagged.

## Requirements

* Windows with a C++17 compiler (e.g., MinGW-w64 `g++`)
* A free `Auth-Key` from [https://auth.abuse.ch/](https://auth.abuse.ch/)

## Build

```bat
g++ -std=c++17 -O2 -mconsole closerlook.cpp -lwinhttp -o closerlook.exe

```

## Usage

**1. Set your API key (one-time setup):**

```bat
closerlook.exe --set-key YOUR_AUTH_KEY

```

**2. Check a hash:**

```bat
closerlook.exe 09871f20064bf8a5f5c7e65a2c8a67ed12fae8177ce7f55a4097265d77f6bb06

```

Or run with no arguments to enter the hash interactively:

```bat
closerlook.exe

```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean / Unknown (hash not found on MalwareBazaar) |
| `1` | Error (missing key, invalid input, or network failure) |
| `2` | Flagged (known malware match on MalwareBazaar) |

```

```
