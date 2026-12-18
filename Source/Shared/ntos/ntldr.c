/************************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2014 - 2026
*
*  TITLE:       NTLDR.C
*
*  VERSION:     2.00
*
*  DATE:        18 Dec 2026
*
*  NT loader raw parsing related code.
*
*  Depends on:    ntos.h
*                 apisetx.h
*                 minirtl
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
************************************************************************************/

#include "ntldr.h"

PFNNTLDR_EXCEPT_FILTER NtpLdrExceptionFilter = NULL;

INT NtLdrExceptionFilter(
    _In_ UINT ExceptionCode,
    _In_ EXCEPTION_POINTERS* ExceptionPointers);

#define NTLDR_EXCEPTION_FILTER NtLdrExceptionFilter(GetExceptionCode(), GetExceptionInformation())
#define SYSCALL_SIGNATURE 0xb8d18b4c // mov r10, rcx; mov eax


/*
* NtLdrExceptionFilter
*
* Purpose:
*
* Default exception filter with optional custom callback.
*
*/
INT NtLdrExceptionFilter(
    _In_ UINT ExceptionCode,
    _In_ EXCEPTION_POINTERS* ExceptionPointers
)
{
    if (NtpLdrExceptionFilter)
        return NtpLdrExceptionFilter(ExceptionCode, ExceptionPointers);

    return EXCEPTION_EXECUTE_HANDLER;
}

/*
* NtRawGetProcAddress
*
* Purpose:
*
* Custom GPA.
*
*/
NTSTATUS NtRawGetProcAddress(
    _In_ LPVOID Module,
    _In_ LPCSTR ProcName,
    _In_ PRESOLVE_INFO Pointer
)
{
    PIMAGE_NT_HEADERS ntHeaders;
    PIMAGE_EXPORT_DIRECTORY exp;
    PDWORD fntable, nametable;
    PWORD ordtable;
    ULONG mid, high, low, ordinal;
    ULONG_PTR fnptr, exprva, expsize;
    int r;

    if (Module == NULL)
        return STATUS_INVALID_PARAMETER_1;

    if (ProcName == NULL)
        return STATUS_INVALID_PARAMETER_2;

    if (Pointer == NULL)
        return STATUS_INVALID_PARAMETER_3;

    ntHeaders = RtlImageNtHeader(Module);
    if (ntHeaders == NULL)
        return STATUS_INVALID_IMAGE_FORMAT;

    if (ntHeaders->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return STATUS_OBJECT_NAME_NOT_FOUND;

    exprva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exprva == 0)
        return STATUS_INVALID_IMAGE_FORMAT;

    expsize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

    exp = (PIMAGE_EXPORT_DIRECTORY)((ULONG_PTR)Module + exprva);
    fntable = (PDWORD)((ULONG_PTR)Module + exp->AddressOfFunctions);

    if ((ULONG_PTR)ProcName < 0x10000) {
        // ProcName is ordinal
        if (
            ((ULONG_PTR)ProcName < (ULONG_PTR)exp->Base) ||
            ((ULONG_PTR)ProcName >= (ULONG_PTR)exp->Base + exp->NumberOfFunctions))
            return STATUS_OBJECT_NAME_NOT_FOUND;

        ordinal = (ULONG)((ULONG_PTR)ProcName - exp->Base);
        if (ordinal >= exp->NumberOfFunctions)
            return STATUS_OBJECT_NAME_NOT_FOUND;

        fnptr = fntable[ordinal];

    }
    else {
        // ProcName is ANSI string
        nametable = (PDWORD)((ULONG_PTR)Module + exp->AddressOfNames);
        ordtable = (PWORD)((ULONG_PTR)Module + exp->AddressOfNameOrdinals);

        if (exp->NumberOfNames == 0)
            return STATUS_OBJECT_NAME_NOT_FOUND;

        low = 0;
        high = exp->NumberOfNames;

        do {
            mid = low + (high - low) / 2;
            r = _strcmp_a(ProcName, (LPCSTR)((ULONG_PTR)Module + nametable[mid]));

            if (r > 0)
            {
                low = mid + 1;
            }
            else
            {
                if (r < 0)
                    high = mid;
                else
                    break;
            }
        } while (low < high);

        if (r == 0) {
            if (ordtable[mid] >= exp->NumberOfFunctions)
                return STATUS_INVALID_IMAGE_FORMAT;

            fnptr = fntable[ordtable[mid]];
        }
        else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    }

    if ((fnptr >= exprva) && (fnptr < exprva + expsize))
        Pointer->ResultType = ForwarderString;
    else
        Pointer->ResultType = FunctionCode;

    Pointer->Function = (LPVOID)((ULONG_PTR)Module + fnptr);
    return STATUS_SUCCESS;
}

/*
* NtRawEnumSyscallExports
*
* Purpose:
*
* Enumerate syscall module exports to the table.
*
*/
_Success_(return != 0)
ULONG NtRawEnumSyscallExports(
    _In_ HANDLE HeapHandle,
    _In_ LPVOID Module,
    _Out_ PRAW_SYSCALL_ENTRY * SyscallTable
)
{
    PIMAGE_EXPORT_DIRECTORY pExportDirectory;
    PDWORD FnPtrTable, NameTable;
    PWORD NameOrdTable;
    ULONG_PTR fnptr;
    ULONG i, j, result, exportSize;
    PRAW_SYSCALL_ENTRY newEntry;

    pExportDirectory = (PIMAGE_EXPORT_DIRECTORY)RtlImageDirectoryEntryToData(
        Module,
        TRUE,
        IMAGE_DIRECTORY_ENTRY_EXPORT,
        &exportSize);

    if (pExportDirectory == NULL)
        return 0;

    FnPtrTable = (PDWORD)((ULONG_PTR)Module + pExportDirectory->AddressOfFunctions);
    NameTable = (PDWORD)((ULONG_PTR)Module + pExportDirectory->AddressOfNames);
    NameOrdTable = (PWORD)((ULONG_PTR)Module + pExportDirectory->AddressOfNameOrdinals);

    result = 0;

    for (i = 0; i < pExportDirectory->NumberOfFunctions; ++i) {

        if (FnPtrTable[i] == 0)
            continue;

        fnptr = (ULONG_PTR)Module + FnPtrTable[i];
        if (*(PDWORD)fnptr != SYSCALL_SIGNATURE)
            continue;

        newEntry = (PRAW_SYSCALL_ENTRY)RtlAllocateHeap(HeapHandle,
            HEAP_ZERO_MEMORY, sizeof(RAW_SYSCALL_ENTRY));

        if (newEntry == NULL)
            break;

        newEntry->Index = *(PDWORD)(fnptr + 4);

        for (j = 0; j < pExportDirectory->NumberOfNames; ++j)
        {
            if (NameOrdTable[j] >= pExportDirectory->NumberOfFunctions)
                continue;

            if (NameOrdTable[j] == i)
            {
                _strncpy_a(&newEntry->Name[0],
                    sizeof(newEntry->Name),
                    (LPCSTR)((ULONG_PTR)Module + NameTable[j]),
                    sizeof(newEntry->Name));

                break;
            }
        }

        ++result;

        *SyscallTable = newEntry;
        SyscallTable = &newEntry->NextEntry;
    }

    return result;
}

/*
* NtRawIATEntryToImport
*
* Purpose:
*
* Resolve function name.
*
*/
_Success_(return != NULL)
LPCSTR NtRawIATEntryToImport(
    _In_ LPVOID Module,
    _In_ LPVOID IATEntry,
    _Out_opt_ LPCSTR * ImportModuleName
)
{
    PIMAGE_IMPORT_DESCRIPTOR pImageImportDescriptor;
    ULONG_PTR* rname;
    ULONG size;
    LPVOID* raddr;
    PIMAGE_IMPORT_BY_NAME importByName;

    if (ImportModuleName)
        *ImportModuleName = NULL;

    pImageImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)RtlImageDirectoryEntryToData(
        Module,
        TRUE,
        IMAGE_DIRECTORY_ENTRY_IMPORT,
        &size);

    if (pImageImportDescriptor == NULL)
        return 0;

    while (pImageImportDescriptor->Name != 0) {
        raddr = (LPVOID*)((ULONG_PTR)Module + pImageImportDescriptor->FirstThunk);
        if (pImageImportDescriptor->OriginalFirstThunk == 0)
            rname = (ULONG_PTR*)raddr;
        else
            rname = (ULONG_PTR*)((ULONG_PTR)Module + pImageImportDescriptor->OriginalFirstThunk);

        while (*rname != 0) {
            if (IATEntry == raddr)
            {
                if (((*rname) & IMAGE_ORDINAL_FLAG) == 0)
                {
                    importByName = (PIMAGE_IMPORT_BY_NAME)((ULONG_PTR)Module + *rname);

                    if (ImportModuleName) {
                        *ImportModuleName = (LPCSTR)((ULONG_PTR)Module + pImageImportDescriptor->Name);
                    }
                    return (LPCSTR)&importByName->Name[0];
                }
            }

            ++rname;
            ++raddr;
        }
        ++pImageImportDescriptor;
    }

    return NULL;
}

/*
* ApiSetpValidateNameToResolve
*
* Purpose:
*
* Validate api-set name: minimal length and known prefix (API- or EXT-).
*
* Ported from WinDepends project (src/WinDepends.Core/apiset.c), V6 variant.
*
*/
BOOLEAN ApiSetpValidateNameToResolve(
    _In_ PCUNICODE_STRING ApiSetNameToResolve
)
{
    PWCHAR nameBuffer;
    ULONG64 nameBufferPrefix;

    //
    // Name must be long enough to hold the 8 byte prefix and at least one
    // additional character, guard the prefix read below.
    //
    if (ApiSetNameToResolve->Length < API_SET_PREFIX_NAME_LENGTH * sizeof(WCHAR))
        return FALSE;

    nameBuffer = ApiSetNameToResolve->Buffer;
    nameBufferPrefix = API_SET_TO_UPPER_PREFIX(((ULONG64*)nameBuffer)[0]);
    if (nameBufferPrefix != API_SET_PREFIX_API && nameBufferPrefix != API_SET_PREFIX_EXT)
        return FALSE;

    return TRUE;
}

/*
* Resolution ported from WinDepends project (src/WinDepends.Core/apiset.c), V6 variant.
*/

/*
* ApiSetpSearchForApiSetV6
*
* Purpose:
*
* Find apiset namespace entry by hash from it name.
*
*/
PAPI_SET_NAMESPACE_ENTRY_V6 ApiSetpSearchForApiSetV6(
    _In_ PAPI_SET_NAMESPACE_ARRAY_V6 ApiSetNamespace,
    _In_ PWCHAR ApiSetNameToResolve,
    _In_ USHORT ApiSetNameToResolveLength)
{
    WCHAR wch;
    USHORT i;
    ULONG entryHash;
    LONG low, middle, high;
    PAPI_SET_HASH_ENTRY_V6 hashEntry;
    PAPI_SET_NAMESPACE_ENTRY_V6 foundEntry;

    if ((ApiSetNamespace->Count == 0) || (ApiSetNameToResolveLength == 0))
        return NULL;

    //
    // Calculate lookup hash.
    //
    entryHash = 0;
    for (i = 0; i < ApiSetNameToResolveLength; i++) {
        wch = locase_w(ApiSetNameToResolve[i]);
        entryHash = entryHash * ApiSetNamespace->HashMultiplier + wch;
    }

    //
    // Search for hash.
    //
    foundEntry = NULL;
    low = 0;
    high = (LONG)ApiSetNamespace->Count - 1;

    while (high >= low) {
        middle = (low + high) >> 1;

        hashEntry = API_SET_TO_HASH_ENTRY(ApiSetNamespace, middle);

        if (entryHash < hashEntry->Hash) {
            high = middle - 1;
        }
        else if (entryHash > hashEntry->Hash) {
            low = middle + 1;
        }
        else {
            foundEntry = API_SET_TO_NAMESPACE_ENTRY(ApiSetNamespace, hashEntry);
            break;
        }
    }

    if (high < low || foundEntry == NULL)
        return NULL;

    //
    // Verify entry name, it is stored up to the last hyphen.
    //
    if (0 == RtlCompareUnicodeStrings(ApiSetNameToResolve,
        ApiSetNameToResolveLength,
        API_SET_TO_NAMESPACE_ENTRY_NAME(ApiSetNamespace, foundEntry),
        foundEntry->HashNameLength / sizeof(WCHAR),
        TRUE))
    {
        return foundEntry;
    }

    return NULL;
}

/*
* ApiSetpSearchForApiSetHostV6
*
* Purpose:
*
* Resolve host library by parent name, fallback to default host entry.
*
*/
PAPI_SET_VALUE_ENTRY_V6 ApiSetpSearchForApiSetHostV6(
    _In_ PAPI_SET_NAMESPACE_ENTRY_V6 Entry,
    _In_ PWCHAR ApiSetNameToResolve,
    _In_ USHORT ApiSetNameToResolveLength,
    _In_ PAPI_SET_NAMESPACE_ARRAY_V6 ApiSetNamespace)
{
    LONG result, low, middle, high;
    PAPI_SET_VALUE_ENTRY_V6 foundEntry;
    PAPI_SET_VALUE_ENTRY_V6 hostEntry;

    foundEntry = API_SET_TO_VALUE_ENTRY(ApiSetNamespace, Entry, 0);

    high = (LONG)Entry->Count - 1;
    if (high == 0)
        return foundEntry;

    low = 1;
    while (low <= high) {
        middle = (low + high) >> 1;

        hostEntry = API_SET_TO_VALUE_ENTRY(ApiSetNamespace, Entry, middle);

        result = RtlCompareUnicodeStrings(ApiSetNameToResolve,
            ApiSetNameToResolveLength,
            API_SET_TO_VALUE_NAME(ApiSetNamespace, hostEntry),
            hostEntry->NameLength / sizeof(WCHAR),
            TRUE);

        if (result < 0) {
            high = middle - 1;
        }
        else if (result > 0) {
            low = middle + 1;
        }
        else {
            foundEntry = API_SET_TO_VALUE_ENTRY(ApiSetNamespace, Entry, middle);
            break;
        }
    }

    //
    // Parent name is not listed, resolve to default host entry.
    //
    return foundEntry;
}

/*
* NtRawApiSetResolveLibrary
*
* Purpose:
*
* Resolve apiset library name.
*
* Remark:
*
* Only V6 schema is supported (Win10+).
* Resolved host library name buffer is allocated by this routine, caller is
* responsible for freeing it with RtlFreeUnicodeString.
*
*/
NTSTATUS NtRawApiSetResolveLibrary(
    _In_ PVOID Namespace,
    _In_ PCUNICODE_STRING ApiSetToResolve,
    _In_opt_ PCUNICODE_STRING ApiSetParentName,
    _Inout_ PUNICODE_STRING ResolvedHostLibraryName)
{
    NTSTATUS Status = STATUS_APISET_NOT_PRESENT;
    BOOLEAN Resolved = FALSE;
    PWCHAR nameBuffer, pwch, hostNameBuffer;
    USHORT effectiveLength;
    ULONG nameBufferLength;
    PAPI_SET_NAMESPACE_ARRAY_V6 ApiSetNamespace = (PAPI_SET_NAMESPACE_ARRAY_V6)Namespace;
    PAPI_SET_NAMESPACE_ENTRY_V6 resolvedNamespaceEntry;
    PAPI_SET_VALUE_ENTRY_V6 hostEntry;

    __try {

        //
        // Only Win10+ version supported.
        //
        if (ApiSetNamespace->Version != API_SET_SCHEMA_VERSION_V6)
            return STATUS_UNKNOWN_REVISION;

        //
        // Must include something except known prefix type.
        //
        if (!ApiSetpValidateNameToResolve(ApiSetToResolve))
            return STATUS_INVALID_PARAMETER;

        //
        // Calculate length without everything after last hyphen including dll suffix.
        //
        nameBuffer = ApiSetToResolve->Buffer;
        nameBufferLength = (ULONG)ApiSetToResolve->Length;
        pwch = (PWCHAR)RtlOffsetToPointer(nameBuffer, nameBufferLength);

        do {
            if (nameBufferLength <= 1)
                break;

            nameBufferLength -= sizeof(WCHAR);
            --pwch;

        } while (*pwch != L'-');

        effectiveLength = (USHORT)(nameBufferLength / sizeof(WCHAR));
        if (effectiveLength == 0)
            return STATUS_INVALID_PARAMETER;

        //
        // Resolve apiset entry.
        //
        resolvedNamespaceEntry = ApiSetpSearchForApiSetV6(ApiSetNamespace,
            nameBuffer,
            effectiveLength);

        if (resolvedNamespaceEntry == NULL)
            return STATUS_APISET_NOT_PRESENT;

        //
        // If parent name specified and resolved entry has more than 1 value
        // entry, search host by parent name, otherwise use default host entry.
        //
        if (resolvedNamespaceEntry->Count > 1 && ApiSetParentName) {

            hostEntry = ApiSetpSearchForApiSetHostV6(resolvedNamespaceEntry,
                ApiSetParentName->Buffer,
                ApiSetParentName->Length / sizeof(WCHAR),
                ApiSetNamespace);

        }
        else if (resolvedNamespaceEntry->Count > 0) {

            hostEntry = API_SET_TO_VALUE_ENTRY(ApiSetNamespace,
                resolvedNamespaceEntry,
                0);
        }
        else {
            return STATUS_APISET_NOT_PRESENT;
        }

        //
        // Host entry is marked as empty, apiset is present but not hosted.
        //
        if (API_SET_EMPTY_NAMESPACE_VALUE(hostEntry))
            return STATUS_APISET_NOT_HOSTED;

        //
        // Host library name is not null terminated, allocate a copy for caller.
        //
        hostNameBuffer = (PWCHAR)RtlAllocateHeap(
            NtCurrentPeb()->ProcessHeap,
            HEAP_ZERO_MEMORY,
            (SIZE_T)hostEntry->ValueLength + sizeof(UNICODE_NULL));

        if (hostNameBuffer) {

            RtlCopyMemory(hostNameBuffer,
                (PWCHAR)RtlOffsetToPointer(ApiSetNamespace, hostEntry->ValueOffset),
                (SIZE_T)hostEntry->ValueLength);

            ResolvedHostLibraryName->Length = (USHORT)hostEntry->ValueLength;
            ResolvedHostLibraryName->MaximumLength = (USHORT)hostEntry->ValueLength;
            ResolvedHostLibraryName->Buffer = hostNameBuffer;
            Resolved = TRUE;
        }
        else {
            Status = STATUS_NO_MEMORY;
        }

    }
    __except (NTLDR_EXCEPTION_FILTER)
    {
        return GetExceptionCode();
    }

    return Resolved ? STATUS_SUCCESS : Status;
}
