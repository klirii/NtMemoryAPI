/*
 * ============================================================================
 *  Copyright (c) 2026 klirii
 *  GitHub: https://github.com/klirii
 *  All rights reserved.
 * ============================================================================
 */

#pragma once
#include <intrin.h>
#include <string>
#include <format>

#include "syscall.hpp"

// ==============================
// ---------- Macroses ----------
// ==============================
#ifdef NTMEMORYAPI_DEBUG

#define _DEBUG_LOG(type, message) std::cout << "[" << type << "] " << message << std::endl;

#define DEBUG_ERROR(message)   _DEBUG_LOG("ERROR", message);
#define DEBUG_WARNING(message) _DEBUG_LOG("WARNING", message);
#define DEBUG_INFO(message)    _DEBUG_LOG("INFO", message);

#else

#define DEBUG_ERROR(...)   ((void)0);
#define DEBUG_WARNING(...) ((void)0);
#define DEBUG_INFO(...)    ((void)0);

#endif

#ifdef NTMEMORYAPI_USE_EXCEPTIONS
#define THROW_EXCEPTION(error) throw std::runtime_error(error);
#else
#define THROW_EXCEPTION(...) ((void)0);
#endif

// NT Statuses
#define STATUS_INFO_LENGTH_MISMATCH (NTSTATUS)0xC0000004L

namespace ntmemoryapi {
    namespace errors {
        class Error {
        public:
            std::string message;

            Error(std::string message) {
                this->message = message;
            }

            virtual void handle() {
                DEBUG_ERROR(message);
                THROW_EXCEPTION(message);
            }
        };

        class GetProcessIdByNameError : public Error {
        public:
            GetProcessIdByNameError(std::string pname) : Error(std::format("Unable to get process id by name {}!", pname)) {}
        };

        class GetModuleBaseError : public Error {
        public:
            GetModuleBaseError(std::string name) : Error(std::format("Unable to get {} module base!", name)) {}
        };

        class NtError : public Error {
        public:
            NTSTATUS status = NULL;

            NtError(std::string message, NTSTATUS status) : Error(message) {
                this->status = status;
            }

            void handle() override {
                DEBUG_ERROR(message + std::format(" Failed with status: {:#0x}", (unsigned long)status));
                THROW_EXCEPTION(message);
            }
        };

        class OpenProcessError : public NtError {
        public:
            OpenProcessError(DWORD pid, NTSTATUS status) : 
                NtError(
                    std::format("Unable to open process {}!", pid), 
                    status
                ) {}
        };

        class QuerySystemInformationError : public NtError {
        public:
            QuerySystemInformationError(NTSTATUS status) :
                NtError("Unable to query system information!", status) {}
        };

        class QueryInformationProcessError : public NtError {
        public:
            QueryInformationProcessError(NTSTATUS status) :
                NtError("Unable to query process information!", status) {
            }
        };

        class QueryVirtualMemoryError : public NtError {
        public:
            QueryVirtualMemoryError(uint64_t address, NTSTATUS status) :
                NtError(
                    std::format("Unable to query virtual memory at address {}!", (void*)address),
                    status
                ) {
            }
        };

        class ProtectVirtualMemoryError : public NtError {
        public:
            ProtectVirtualMemoryError(uint64_t address, NTSTATUS status) :
                NtError(
                    std::format("Unable to change memory protection at address {}!", (void*)address),
                    status
                ) {
            }
        };

        class CloseHandleError : public NtError {
        public:
            CloseHandleError(HANDLE handle, NTSTATUS status) :
                NtError(
                    std::format("Unable to close handle {}!", handle), 
                    status
                ) {}
        };

        class ReadVirtualMemoryError : public NtError {
        public:
            ReadVirtualMemoryError(uint64_t address, NTSTATUS status) :
                NtError(
                    std::format("Unable to read virtual memory at address {}!", (void*)address),
                    status
                ) {}
        };

        class WriteVirtualMemoryError : public NtError {
        public:
            WriteVirtualMemoryError(uint64_t address, size_t size, NTSTATUS status) :
                NtError(
                    std::format("Unable to write {} bytes to virtual memory at address {}!", size, (void*)address),
                    status
                ) {}
        };
    }

    namespace utils {
        std::string pwstr_to_string(PWSTR str) {
            if (!str) return {};

            int size = WideCharToMultiByte(CP_UTF8, NULL, str, -1, nullptr, 0, nullptr, nullptr);
            std::string result(size - 1, '\0');

            WideCharToMultiByte(CP_UTF8, NULL, str, -1, result.data(), size, nullptr, nullptr);
            return result;
        }

        std::string bytes_to_hex_str(const uint8_t* data, size_t size) {
            static char hex[] = "0123456789ABCDEF";

            if (size == 0)
                return {};

            std::string result;
            result.resize(size * 3 - 1);

            char* p = result.data();

            for (size_t i = 0; i < size; ++i) {
                *p++ = hex[data[i] >> 4];
                *p++ = hex[data[i] & 0xF];

                if (i + 1 != size)
                    *p++ = ' ';
            }

            return result;
        }
    }

    // ===========================
    // ---------- Types ----------
    // ===========================

    // Custom syscall manager
    using SectionJmpManager = syscall::Manager<
        syscall::policies::allocator::section, // Allocates memory using NtCreateSection with SEC_NO_CHANGE flag (patching protection)
        syscall::policies::generator::gadget,  // Jumps to a syscall; ret gadget found in ntdll.dll
        syscall::ParserChain_t<
        syscall::policies::parser::directory,  // Main parser: uses exception directory (.pdata) and export table to determine the order of syscalls
        syscall::policies::parser::signature   // Fallback parser: scans functions prologues for the mov r10, rcx; mov eax, syscall_id signature with hooks detection
        >
    >;

    // NtAPI Types
    typedef struct _PEB_LDR_DATA {
        ULONG Length;
        BOOLEAN Initialized;
        PVOID SsHandle;
        LIST_ENTRY InLoadOrderModuleList;
        LIST_ENTRY InMemoryOrderModuleList;
        LIST_ENTRY InInitializationOrderModuleList;
    } PEB_LDR_DATA, * PPEB_LDR_DATA;

    typedef struct _LDR_DATA_TABLE_ENTRY {
        LIST_ENTRY InLoadOrderLinks;
        LIST_ENTRY InMemoryOrderLinks;
        LIST_ENTRY InInitializationOrderLinks;
        PVOID DllBase;
        PVOID EntryPoint;
        ULONG SizeOfImage;
        UNICODE_STRING FullDllName;
        UNICODE_STRING BaseDllName;
        ULONG Flags;
        WORD LoadCount;
        WORD TlsIndex;

        union {
            LIST_ENTRY HashLinks;

            struct {
                PVOID SectionPointer;
                ULONG CheckSum;
            };
        };

        union {
            ULONG TimeDateStamp;
            PVOID LoadedImports;
        };

        _ACTIVATION_CONTEXT* EntryPointActivationContext;
        PVOID PatchInformation;
        LIST_ENTRY ForwarderLinks;
        LIST_ENTRY ServiceTagLinks;
        LIST_ENTRY StaticLinks;
    } LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

    typedef struct _SYSTEM_BASIC_INFORMATION {
        ULONG Reserved;
        ULONG TimerResolution;
        ULONG PageSize;
        ULONG NumberOfPhysicalPages;
        ULONG LowestPhysicalPageNumber;
        ULONG HighestPhysicalPageNumber;
        ULONG_PTR AllocationGranularity;
        ULONG_PTR MinimumUserModeAddress;
        ULONG_PTR MaximumUserModeAddress;
        KAFFINITY ActiveProcessorsAffinityMask;
        CCHAR NumberOfProcessors;
    } SYSTEM_BASIC_INFORMATION;

    typedef enum _MEMORY_INFORMATION_CLASS {
        MemoryBasicInformation = 0,
        MemoryWorkingSetInformation = 1,
        MemoryMappedFilenameInformation = 2,
        MemoryRegionInformation = 3,
        MemoryWorkingSetExInformation = 4,
        MemorySharedCommitInformation = 5,
        MemoryImageInformation = 6,
        MemoryRegionInformationEx = 7,
        MemoryPrivilegedBasicInformation = 8,
        MemoryEnclaveImageInformation = 9,
        MemoryBasicInformationCapped = 10,
        MemoryPhysicalContiguityInformation = 11,
        MemoryBadInformation = 12,
        MemoryBadInformationAllProcesses = 13,
        MemoryImageExtensionInformation = 14,
        MemoryHotPatchInformation = 15,
        MaxMemoryInfoClass
    } MEMORY_INFORMATION_CLASS;

    // Pattern scan lib types
    struct ScanAOBResult {
        uint64_t* pointer;
        size_t size;
    };

    extern "C" int scanAOB(
        const uint8_t* buffer_ptr,
        size_t buffer_ptr_len,
        const char* pattern_ptr,
        uint64_t start_address,
        size_t search_first,
        struct ScanAOBResult* result
    );

    extern "C" void freeScanAOB(struct ScanAOBResult* result);

    using memory_region_filter_t = bool (*)(const MEMORY_BASIC_INFORMATION&);

    // =============================
    // ---------- Classes ----------
    // =============================
    class Process {
    private:
        inline static SectionJmpManager syscall_manager;

        static bool default_memory_region_filter(const MEMORY_BASIC_INFORMATION& mbi) {
            if (mbi.State == MEM_COMMIT and mbi.Protect != PAGE_NOACCESS)
                return true;

            return false;
        }

        static bool is_page_guard_region_allowed(const MEMORY_BASIC_INFORMATION& mbi, bool scan_page_guard_regions) {
            if ((mbi.Protect & PAGE_GUARD) and !scan_page_guard_regions)
                return false;

            return true;
        }

    public:
        HANDLE handle = nullptr;

        Process(const char* name, DWORD pid = NULL, DWORD access_flags = PROCESS_ALL_ACCESS) {
            if (!name) {
                handle = open(pid, access_flags);
                return;
            }

            pid = get_pid_by_pname(name);
            if (!pid) return;

            handle = open(pid, access_flags);
        }

        Process() = default;

        ~Process() {
            if (handle)
                close_handle(handle);
        }

        static void close_handle(HANDLE handle) {
            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtClose"),
                handle
            );

            if (!NT_SUCCESS(status))
                errors::CloseHandleError(handle, status).handle();
        }

        static DWORD get_pid_by_pname(const char* pname) {
            // Start size
            int buffer_size = 0x100000;
            std::vector<BYTE> buffer(buffer_size);

            bool is_length_mismatch = false;

            while (!is_length_mismatch) {
                buffer.resize(buffer_size);
                NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                    SYSCALL_ID("NtQuerySystemInformation"),
                    SystemProcessInformation,
                    buffer.data(),
                    buffer_size,
                    &buffer_size
                );

                if (status == STATUS_INFO_LENGTH_MISMATCH) {
                    continue;
                    Sleep(1);
                }

                is_length_mismatch = true;

                if (!NT_SUCCESS(status))
                    errors::QuerySystemInformationError(status).handle();
            }

            PSYSTEM_PROCESS_INFORMATION spi = (PSYSTEM_PROCESS_INFORMATION)buffer.data();

            while (spi) {
                if (spi->ImageName.Buffer && utils::pwstr_to_string(spi->ImageName.Buffer) == pname)
                    return (DWORD)(ULONG_PTR)spi->UniqueProcessId;

                if (spi->NextEntryOffset == 0)
                    break;

                spi = (PSYSTEM_PROCESS_INFORMATION)((uint8_t*)spi + spi->NextEntryOffset);
            }

            errors::GetProcessIdByNameError(pname).handle();
            return NULL;
        }

        static HANDLE open(DWORD pid, DWORD desired_access) {
            HANDLE phandle = NULL;

            // Initializing OBJECT_ATTRIBUTES (passing NULLs for attributes)
            OBJECT_ATTRIBUTES obj_attrs;
            InitializeObjectAttributes(&obj_attrs, NULL, 0, NULL, NULL);

            // Filling client_id with target process id
            CLIENT_ID client_id;
            client_id.UniqueProcess = (HANDLE)(ULONG_PTR)pid;
            client_id.UniqueThread = NULL;

            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtOpenProcess"),
                &phandle,
                desired_access,
                &obj_attrs,
                &client_id
            );

            if (!NT_SUCCESS(status))
                errors::OpenProcessError(pid, status).handle();

            return phandle;
        }

        static SYSTEM_BASIC_INFORMATION get_system_info() {
            SYSTEM_BASIC_INFORMATION sbi = { NULL };

            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtQuerySystemInformation"),
                SystemBasicInformation,
                &sbi,
                sizeof(sbi),
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::QuerySystemInformationError(status).handle();

            return sbi;
        }

        MEMORY_BASIC_INFORMATION virtual_query(uint64_t address) {
            MEMORY_BASIC_INFORMATION mbi = { NULL };

            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtQueryVirtualMemory"),
                handle,
                (PVOID)address,
                MemoryBasicInformation,
                &mbi,
                sizeof(mbi),
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::QueryVirtualMemoryError(address, status).handle();

            return mbi;
        }

        void virtual_protect(uint64_t address, size_t size, ULONG new_protect, ULONG* old_protect = nullptr) {
            ULONG _old_protect = NULL;

            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtProtectVirtualMemory"),
                handle,
                (PVOID*)&address,
                &size,
                new_protect,
                &_old_protect
            );

            if (!NT_SUCCESS(status))
                errors::ProtectVirtualMemoryError(address, status).handle();

            if (old_protect)
                *old_protect = _old_protect;
        }

        template<typename T>
        T read(uint64_t address) {
            T buffer;

            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtReadVirtualMemory"),
                handle,
                address,
                &buffer,
                sizeof(T),
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::ReadVirtualMemoryError(address, status).handle();

            return buffer;
        }

        void read_bytes(uint64_t address, uint8_t* buffer, size_t size) {
            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtReadVirtualMemory"),
                handle,
                address,
                buffer,
                size,
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::ReadVirtualMemoryError(address, status).handle();
        }

        template<typename T>
        void write(uint64_t address, T value) {
            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtWriteVirtualMemory"),
                handle,
                address,
                &value,
                sizeof(T),
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::WriteVirtualMemoryError(address, status).handle();
        }

        void write_bytes(uint64_t address, uint8_t* buffer, size_t size) {
            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtWriteVirtualMemory"),
                handle,
                address,
                buffer,
                size,
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::WriteVirtualMemoryError(address, size, status).handle();
        }

        PEB get_peb() {
            PROCESS_BASIC_INFORMATION pbi = { NULL };

            NTSTATUS status = syscall_manager.invoke<NTSTATUS>(
                SYSCALL_ID("NtQueryInformationProcess"),
                handle,
                ProcessBasicInformation,
                &pbi,
                sizeof(pbi),
                nullptr
            );

            if (!NT_SUCCESS(status))
                errors::QueryInformationProcessError(status).handle();

            return read<PEB>((uint64_t)pbi.PebBaseAddress);
        }

        uint64_t get_module_base(const char* name) {
            PEB peb = get_peb();
            PEB_LDR_DATA ldr = read<PEB_LDR_DATA>((uint64_t)peb.Ldr);

            PVOID current = ldr.InLoadOrderModuleList.Flink;
            LIST_ENTRY* remote_head = (LIST_ENTRY*)((uint64_t)peb.Ldr + offsetof(PEB_LDR_DATA, InLoadOrderModuleList));

            while (current != remote_head) {
                uint64_t entry_addr = (uint64_t)current - offsetof(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                LDR_DATA_TABLE_ENTRY entry = read<LDR_DATA_TABLE_ENTRY>(entry_addr);

                // Reading module name to the vector
                std::vector<wchar_t> entry_name(entry.BaseDllName.Length / sizeof(wchar_t) + 1);
                read_bytes((uint64_t)entry.BaseDllName.Buffer, (uint8_t*)entry_name.data(), entry.BaseDllName.Length);

                // Null terminator
                entry_name.back() = L'\0';

                if (utils::pwstr_to_string(entry_name.data()) == name)
                    return (uint64_t)entry.DllBase;

                current = entry.InLoadOrderLinks.Flink;
            }

            errors::GetModuleBaseError(name).handle();
            return NULL;
        }

        std::vector<uint64_t> pattern_scan(
            std::string pattern,
            uint64_t start_address = NULL,
            uint64_t end_address = NULL,
            bool scan_page_guard_regions = false,
            memory_region_filter_t should_scan_region = default_memory_region_filter
        ) {
            std::vector<uint64_t> results;

            SYSTEM_BASIC_INFORMATION sbi = get_system_info();
            if (!start_address) start_address = sbi.MinimumUserModeAddress;
            if (!end_address) end_address = sbi.MaximumUserModeAddress;

            uint64_t current_address = start_address;

            while (current_address < end_address) {
                // Getting memory region information
                MEMORY_BASIC_INFORMATION mbi = virtual_query(current_address);
                if (!mbi.BaseAddress) break;

                // Removing PAGE_GUARD if memory region has it and scan_page_guard_regions == true
                if (mbi.Protect & PAGE_GUARD and scan_page_guard_regions)
                    virtual_protect((uint64_t)mbi.BaseAddress, mbi.RegionSize, mbi.Protect & ~PAGE_GUARD);

                if (should_scan_region(mbi) and is_page_guard_region_allowed(mbi, scan_page_guard_regions)) {
                    // Reading memory region bytes
                    std::vector<uint8_t> bytes(mbi.RegionSize);
                    read_bytes((uint64_t)mbi.BaseAddress, bytes.data(), mbi.RegionSize);

                    // Looking for a pattern
                    ScanAOBResult scan_result = { NULL };
                    scanAOB(bytes.data(), mbi.RegionSize, pattern.c_str(), (uint64_t)mbi.BaseAddress, NULL, &scan_result);

                    // Adding found addresses to results
                    if (scan_result.size)
                        results.insert(results.end(), scan_result.pointer, scan_result.pointer + scan_result.size);
                }

                if (scan_page_guard_regions)
                    virtual_protect((uint64_t)mbi.BaseAddress, mbi.RegionSize, mbi.Protect);

                current_address += mbi.RegionSize;
            }

            return results;
        }
    };
}