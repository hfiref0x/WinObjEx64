/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2015 - 2026
*
*  TITLE:       PROPSECURITY.C
*
*  VERSION:     2.12
*
*  DATE:        18 Dec 2026
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
#include "global.h"
#include "propSecurityConsts.h"

typedef struct _ObjectSecurityVtbl ObjectSecurityVtbl, * PObjectSecurityVtbl;

//class
typedef struct _IObjectSecurity {
    ObjectSecurityVtbl* lpVtbl;
    ULONG RefCount;
    ULONG psiFlags;
    ULONG dwAccessMax;
    GENERIC_MAPPING GenericMapping;
    ACCESS_MASK ValidAccessMask;
    HINSTANCE hInstance;
    PROP_OBJECT_INFO* ObjectContext;
    PSI_ACCESS AccessTable;//dynamically allocated access table
    POPENOBJECTMETHOD OpenObjectMethod;
    PCLOSEOBJECTMETHOD CloseObjectMethod;
} IObjectSecurity, * PIObjectSecurity;


//Vtbl prototypes

typedef HRESULT(STDMETHODCALLTYPE* pQueryInterface)(
    _In_ IObjectSecurity* This,
    _In_ REFIID riid,
    _Out_ void** ppvObject);

typedef ULONG(STDMETHODCALLTYPE* pAddRef)(
    _In_ IObjectSecurity* This);

typedef ULONG(STDMETHODCALLTYPE* pRelease)(
    _In_ IObjectSecurity* This);

// *** ISecurityInformation methods ***
typedef HRESULT(STDMETHODCALLTYPE* pGetObjectInformation)(
    _In_ IObjectSecurity* This,
    _Out_ PSI_OBJECT_INFO pObjectInfo);

typedef HRESULT(STDMETHODCALLTYPE* pGetSecurity)(
    _In_ IObjectSecurity* This,
    _In_ SECURITY_INFORMATION RequestedInformation,
    _Out_ PSECURITY_DESCRIPTOR* ppSecurityDescriptor,
    _In_ BOOL fDefault);

typedef HRESULT(STDMETHODCALLTYPE* pSetSecurity)(
    _In_ IObjectSecurity* This,
    _In_ SECURITY_INFORMATION SecurityInformation,
    _In_ PSECURITY_DESCRIPTOR pSecurityDescriptor);

typedef HRESULT(STDMETHODCALLTYPE* pGetAccessRights)(
    _In_ IObjectSecurity* This,
    _In_ const GUID* pguidObjectType,
    _In_ DWORD dwFlags,
    _Out_ PSI_ACCESS* ppAccess,
    _Out_ ULONG* pcAccesses,
    _Out_ ULONG* piDefaultAccess);

typedef HRESULT(STDMETHODCALLTYPE* pMapGeneric)(
    _In_ IObjectSecurity* This,
    _In_ const GUID* pguidObjectType,
    _In_ UCHAR* pAceFlags,
    _In_ ACCESS_MASK* pMask);

typedef HRESULT(STDMETHODCALLTYPE* pGetInheritTypes)(
    _In_ IObjectSecurity* This,
    _Out_ PSI_INHERIT_TYPE* ppInheritTypes,
    _Out_ ULONG* pcInheritTypes);

typedef HRESULT(STDMETHODCALLTYPE* pPropertySheetPageCallback)(
    _In_ IObjectSecurity* This,
    _In_ HWND hwnd,
    _In_ UINT uMsg,
    _In_ SI_PAGE_TYPE uPage);

typedef struct _ObjectSecurityVtbl {
    pQueryInterface             QueryInterface;
    pAddRef                     AddRef;
    pRelease                    Release;
    pGetObjectInformation       GetObjectInformation;
    pGetSecurity                GetSecurity;
    pSetSecurity                SetSecurity;
    pGetAccessRights            GetAccessRights;
    pMapGeneric                 MapGeneric;
    pGetInheritTypes            GetInheritTypes;
    pPropertySheetPageCallback  PropertySheetPageCallback;
} ObjectSecurityVtbl, * PObjectSecurityVtbl;

/*
* propSecurityObjectSupported
*
* Purpose:
*
* Check we can show security for the given object type.
*
*/
BOOL propSecurityObjectSupported(
    _In_ WOBJ_OBJECT_TYPE nTypeIndex
)
{
    WOBJ_OBJECT_TYPE SecuritySupportedTypes[] = {
        ObjectTypeDesktop,
        ObjectTypeDevice,
        ObjectTypeDirectory,
        ObjectTypeEvent,
        ObjectTypeEventPair,
        ObjectTypeFile,
        ObjectTypeIoCompletion,
        ObjectTypeJob,
        ObjectTypeKey,
        ObjectTypeMemoryPartition,
        ObjectTypeMutant,
        ObjectTypePort,
        ObjectTypeProcess,
        ObjectTypeRegistryTransaction,
        ObjectTypeSection,
        ObjectTypeSemaphore,
        ObjectTypeSession,
        ObjectTypeSymbolicLink,
        ObjectTypeThread,
        ObjectTypeTimer,
        ObjectTypeToken,
        ObjectTypeWinstation
    };

    UINT i;
    for (i = 0; i < RTL_NUMBER_OF(SecuritySupportedTypes); i++) {
        if (SecuritySupportedTypes[i] == nTypeIndex)
            return TRUE;
    }

    return FALSE;
}

/*
* propGetAccessTable
*
* Purpose:
*
* Return access rights table and set generic mappings depending on object type.
*
*/
PSI_ACCESS propGetAccessTable(
    _In_ IObjectSecurity* This
)
{
    SI_ACCESS* AccessTable = NULL;

    switch (This->ObjectContext->ObjectTypeIndex) {

    case ObjectTypeDirectory:
        This->dwAccessMax = RTL_NUMBER_OF(T_DirectoryAccessValues);
        AccessTable = (PSI_ACCESS)&T_DirectoryAccessValues;
        break;

    case ObjectTypeFile:
    case ObjectTypeDevice:
        This->dwAccessMax = RTL_NUMBER_OF(T_FileAccessValues);
        AccessTable = (PSI_ACCESS)&T_FileAccessValues;
        break;

    case ObjectTypeSection:
        This->dwAccessMax = RTL_NUMBER_OF(T_SectionAccessValues);
        AccessTable = (PSI_ACCESS)&T_SectionAccessValues;
        break;

    case ObjectTypeEvent:
        This->dwAccessMax = RTL_NUMBER_OF(T_EventAccessValues);
        AccessTable = (PSI_ACCESS)&T_EventAccessValues;
        break;

    case ObjectTypeMutant:
        This->dwAccessMax = RTL_NUMBER_OF(T_MutantAccessValues);
        AccessTable = (PSI_ACCESS)&T_MutantAccessValues;
        break;

    case ObjectTypeDesktop:
        This->dwAccessMax = RTL_NUMBER_OF(T_DesktopAccessValues);
        AccessTable = (PSI_ACCESS)&T_DesktopAccessValues;
        break;

    case ObjectTypeWinstation:
        This->dwAccessMax = RTL_NUMBER_OF(T_WinStationAccessValues);
        AccessTable = (PSI_ACCESS)&T_WinStationAccessValues;
        break;

    case ObjectTypeKey:
        This->dwAccessMax = RTL_NUMBER_OF(T_KeyAccessValues);
        AccessTable = (PSI_ACCESS)&T_KeyAccessValues;
        break;

    case ObjectTypeSemaphore:
        This->dwAccessMax = RTL_NUMBER_OF(T_SemaphoreAccessValues);
        AccessTable = (PSI_ACCESS)&T_SemaphoreAccessValues;
        break;

    case ObjectTypeSymbolicLink:
        This->dwAccessMax = RTL_NUMBER_OF(T_SymlinkAccessValues);
        AccessTable = (PSI_ACCESS)&T_SymlinkAccessValues;
        break;

    case ObjectTypeTimer:
        This->dwAccessMax = RTL_NUMBER_OF(T_TimerAccessValues);
        AccessTable = (PSI_ACCESS)&T_TimerAccessValues;
        break;

    case ObjectTypeJob:
        This->dwAccessMax = RTL_NUMBER_OF(T_JobAccessValues);
        AccessTable = (PSI_ACCESS)&T_JobAccessValues;
        break;

    case ObjectTypeSession:
        This->dwAccessMax = RTL_NUMBER_OF(T_SessionAccessValues);
        AccessTable = (PSI_ACCESS)&T_SessionAccessValues;
        break;

    case ObjectTypeIoCompletion:
    case ObjectTypeIoCompletionReserve:
        This->dwAccessMax = RTL_NUMBER_OF(T_IoCompletionAccessValues);
        AccessTable = (PSI_ACCESS)&T_IoCompletionAccessValues;
        break;

    case ObjectTypeMemoryPartition:
        This->dwAccessMax = RTL_NUMBER_OF(T_MemoryPartitionAccessValues);
        AccessTable = (PSI_ACCESS)&T_MemoryPartitionAccessValues;
        break;

    case ObjectTypeProcess:
        This->dwAccessMax = RTL_NUMBER_OF(T_ProcessAccessValues);
        AccessTable = (PSI_ACCESS)&T_ProcessAccessValues;
        break;

    case ObjectTypeThread:
        This->dwAccessMax = RTL_NUMBER_OF(T_ThreadAccessValues);
        AccessTable = (PSI_ACCESS)&T_ThreadAccessValues;
        break;

    case ObjectTypeToken:
        This->dwAccessMax = RTL_NUMBER_OF(T_TokenAccessValues);
        AccessTable = (PSI_ACCESS)&T_TokenAccessValues;
        break;

    case ObjectTypePort:
        This->dwAccessMax = RTL_NUMBER_OF(T_PortAccessValues);
        AccessTable = (PSI_ACCESS)&T_PortAccessValues;
        break;

    case ObjectTypeRegistryTransaction:
        This->dwAccessMax = RTL_NUMBER_OF(T_TransactionAccessValues);
        AccessTable = (PSI_ACCESS)&T_TransactionAccessValues;
        break;
    }

    return AccessTable;
}

/*
* propGetObjectAccessMask
*
* Purpose:
*
* Query required access mask to get/set object security.
*
*/
ACCESS_MASK propGetObjectAccessMask(
    _In_ SECURITY_INFORMATION SecurityInformation,
    _In_ BOOL fSet
)
{
    ACCESS_MASK AccessMask = 0;

    if (fSet) {
        if ((SecurityInformation & OWNER_SECURITY_INFORMATION) ||
            (SecurityInformation & GROUP_SECURITY_INFORMATION) ||
            (SecurityInformation & LABEL_SECURITY_INFORMATION))
        {
            AccessMask |= WRITE_OWNER;
        }

        if ((SecurityInformation & DACL_SECURITY_INFORMATION) ||
            (SecurityInformation & ATTRIBUTE_SECURITY_INFORMATION) ||
            (SecurityInformation & PROTECTED_DACL_SECURITY_INFORMATION) ||
            (SecurityInformation & UNPROTECTED_DACL_SECURITY_INFORMATION))
        {
            AccessMask |= WRITE_DAC;
        }

        if ((SecurityInformation & SACL_SECURITY_INFORMATION) ||
            (SecurityInformation & SCOPE_SECURITY_INFORMATION) ||
            (SecurityInformation & PROTECTED_SACL_SECURITY_INFORMATION) ||
            (SecurityInformation & UNPROTECTED_SACL_SECURITY_INFORMATION))
        {
            AccessMask |= ACCESS_SYSTEM_SECURITY;
        }

        if (SecurityInformation & BACKUP_SECURITY_INFORMATION) {

            AccessMask |= WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY;
        }
    }
    else {
        //get
        if ((SecurityInformation & OWNER_SECURITY_INFORMATION) ||
            (SecurityInformation & GROUP_SECURITY_INFORMATION) ||
            (SecurityInformation & DACL_SECURITY_INFORMATION) ||
            (SecurityInformation & LABEL_SECURITY_INFORMATION) ||
            (SecurityInformation & ATTRIBUTE_SECURITY_INFORMATION) ||
            (SecurityInformation & SCOPE_SECURITY_INFORMATION))
        {
            AccessMask |= READ_CONTROL;
        }

        if (SecurityInformation & SACL_SECURITY_INFORMATION) {
            AccessMask |= ACCESS_SYSTEM_SECURITY;
        }

        if (SecurityInformation & BACKUP_SECURITY_INFORMATION) {
            AccessMask |= READ_CONTROL | ACCESS_SYSTEM_SECURITY;
        }

    }
    return AccessMask;
}

HRESULT STDMETHODCALLTYPE QueryInterface(
    _In_ IObjectSecurity* This,
    _In_ REFIID riid,
    _Out_ void** ppvObject
)
{
#if defined(__cplusplus)
    if (IsEqualIID(riid, IID_ISecurityInformation) ||
        IsEqualIID(riid, IID_IUnknown))
#else
    if (IsEqualIID(riid, &IID_ISecurityInformation) ||
        IsEqualIID(riid, &IID_IUnknown))
#endif
    {
        *ppvObject = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }

    *ppvObject = NULL;
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE AddRef(
    _In_ IObjectSecurity* This
)
{
    return ++This->RefCount;
}

ULONG STDMETHODCALLTYPE Release(
    _In_ IObjectSecurity* This
)
{
    This->RefCount--;

    if (This->RefCount == 0) {
        if (This->AccessTable) {
            supHeapFree(This->AccessTable);
        }
        supHeapFree(This);
        return S_OK;
    }
    return This->RefCount;
}

HRESULT STDMETHODCALLTYPE GetObjectInformation(
    _In_ IObjectSecurity* This,
    _Out_ PSI_OBJECT_INFO pObjectInfo
)
{
    pObjectInfo->dwFlags = This->psiFlags;
    pObjectInfo->hInstance = This->hInstance;
    pObjectInfo->pszPageTitle = TEXT("Security");
    pObjectInfo->pszObjectName = This->ObjectContext->NtObjectName.Buffer;
    return S_OK;
}

HRESULT STDMETHODCALLTYPE GetAccessRights(
    _In_ IObjectSecurity* This,
    _In_ const GUID* pguidObjectType,
    _In_ DWORD dwFlags,
    _Out_ PSI_ACCESS* ppAccess,
    _Out_ ULONG* pcAccesses,
    _Out_ ULONG* piDefaultAccess
)
{
    UNREFERENCED_PARAMETER(pguidObjectType);
    UNREFERENCED_PARAMETER(dwFlags);

    *ppAccess = This->AccessTable;
    *pcAccesses = This->dwAccessMax;
    *piDefaultAccess = 0;

    return S_OK;
}

/*
* GetSecurity
*
* Purpose:
*
* Query object security descriptor and return it to security UI.
*
*/
HRESULT STDMETHODCALLTYPE GetSecurity(
    _In_ IObjectSecurity* This,
    _In_ SECURITY_INFORMATION RequestedInformation,
    _Out_ PSECURITY_DESCRIPTOR* ppSecurityDescriptor,
    _In_ BOOL fDefault
)
{
    HRESULT                hResult = E_FAIL;
    HANDLE                 hObject = NULL;
    ULONG                  bytesNeeded = 0x100;
    NTSTATUS               status;
    ACCESS_MASK            DesiredAccess;
    PSECURITY_DESCRIPTOR   pSD;

    if (fDefault) {
        return E_NOTIMPL;
    }

    //open object
    DesiredAccess = propGetObjectAccessMask(RequestedInformation, FALSE);
    if (!This->OpenObjectMethod(This->ObjectContext, &hObject, DesiredAccess)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    do {
        //query object SD
        //warning: system free SD with LocalFree on security dialog destroy
        pSD = LocalAlloc(LPTR, bytesNeeded);
        if (pSD == NULL) {
            hResult = HRESULT_FROM_WIN32(GetLastError());
            break;
        }

        status = NtQuerySecurityObject(hObject,
            RequestedInformation,
            pSD,
            bytesNeeded,
            &bytesNeeded);

        if (status == STATUS_BUFFER_TOO_SMALL) {
            LocalFree(pSD);
            pSD = LocalAlloc(LPTR, bytesNeeded);
            if (pSD == NULL) {
                hResult = HRESULT_FROM_WIN32(GetLastError());
                break;
            }

            status = NtQuerySecurityObject(
                hObject,
                RequestedInformation,
                pSD,
                bytesNeeded,
                &bytesNeeded);
        }

        if (!NT_SUCCESS(status)) {
            hResult = HRESULT_FROM_WIN32(RtlNtStatusToDosError(status));
            break;
        }

        *ppSecurityDescriptor = pSD;
        pSD = NULL; //ownership transfered to caller
        hResult = S_OK;

    } while (FALSE);

    // cleanup
    This->CloseObjectMethod(This->ObjectContext, hObject);
    if (pSD) {
        LocalFree(pSD);
    }
    return hResult;
}

HRESULT STDMETHODCALLTYPE SetSecurity(
    _In_ IObjectSecurity* This,
    _In_ SECURITY_INFORMATION SecurityInformation,
    _In_ PSECURITY_DESCRIPTOR pSecurityDescriptor
)
{
    NTSTATUS       status;
    HANDLE         hObject = NULL;
    ACCESS_MASK    DesiredAccess;

    DesiredAccess = propGetObjectAccessMask(SecurityInformation, TRUE);
    if (!This->OpenObjectMethod(This->ObjectContext, &hObject, DesiredAccess)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    status = NtSetSecurityObject(hObject, SecurityInformation, pSecurityDescriptor);

    //cleanup
    This->CloseObjectMethod(This->ObjectContext, hObject);
    return HRESULT_FROM_WIN32(RtlNtStatusToDosError(status));
}

HRESULT STDMETHODCALLTYPE MapGeneric(
    _In_ IObjectSecurity* This,
    _In_ const GUID* pguidObjectType,
    _In_ UCHAR* pAceFlags,
    _In_ ACCESS_MASK* pMask
)
{
    UNREFERENCED_PARAMETER(pguidObjectType);
    UNREFERENCED_PARAMETER(pAceFlags);

    RtlMapGenericMask(pMask, &This->GenericMapping);
    return S_OK;
}

HRESULT STDMETHODCALLTYPE GetInheritTypes(
    _In_ IObjectSecurity* This,
    _Out_ PSI_INHERIT_TYPE* ppInheritTypes,
    _Out_ ULONG* pcInheritTypes
)
{
    UNREFERENCED_PARAMETER(This);
    UNREFERENCED_PARAMETER(ppInheritTypes);
    UNREFERENCED_PARAMETER(pcInheritTypes);

    return E_NOTIMPL;
}

HRESULT STDMETHODCALLTYPE PropertySheetPageCallback(
    _In_ IObjectSecurity* This,
    _In_ HWND hwnd,
    _In_ UINT uMsg,
    _In_ SI_PAGE_TYPE uPage
)
{
    UNREFERENCED_PARAMETER(This);
    UNREFERENCED_PARAMETER(hwnd);
    UNREFERENCED_PARAMETER(uMsg);
    UNREFERENCED_PARAMETER(uPage);

    return E_NOTIMPL;
}

//class methods
ObjectSecurityVtbl g_Vtbl = {
    QueryInterface,
    AddRef,
    Release,
    GetObjectInformation,
    GetSecurity,
    SetSecurity,
    GetAccessRights,
    MapGeneric,
    GetInheritTypes,
    PropertySheetPageCallback
};

/*
* propSecurityConstructor
*
* Purpose:
*
* Initialize class object, query type info, Vtbl, AccessTable, object specific methods.
*
*/
HRESULT propSecurityConstructor(
    _In_ IObjectSecurity* This,
    _In_ PROP_OBJECT_INFO* Context,
    _In_ POPENOBJECTMETHOD OpenObjectMethod,
    _In_opt_ PCLOSEOBJECTMETHOD CloseObjectMethod,
    _In_ ULONG psiFlags
)
{
    ULONG                       bytesNeeded = 0L;
    NTSTATUS                    status;
    SIZE_T                      Size;
    HRESULT                     hResult;
    HANDLE                      hObject = NULL;
    PSI_ACCESS                  TypeAccessTable = NULL;
    POBJECT_TYPE_INFORMATION    TypeInfo = NULL;

    This->ObjectContext = Context;
    This->OpenObjectMethod = OpenObjectMethod;

    if (CloseObjectMethod == NULL) {
        This->CloseObjectMethod = (PCLOSEOBJECTMETHOD)supCloseObjectFromContext;
    }
    else {
        This->CloseObjectMethod = CloseObjectMethod;
    }

    do {

        if (!This->OpenObjectMethod(Context, &hObject, READ_CONTROL)) {
            hResult = E_ACCESSDENIED;
            break;
        }

        status = supQueryObjectInformation(hObject,
            ObjectTypeInformation,
            &TypeInfo,
            &bytesNeeded);

        if (!NT_SUCCESS(status)) {
            hResult = HRESULT_FROM_WIN32(RtlNtStatusToDosError(status));
            break;
        }

        This->GenericMapping = TypeInfo->GenericMapping;
        This->ValidAccessMask = TypeInfo->ValidAccessMask;

        supHeapFree(TypeInfo);
        TypeInfo = NULL;

        This->lpVtbl = &g_Vtbl;
        This->hInstance = g_WinObj.hInstance;
        This->psiFlags = psiFlags;

        TypeAccessTable = propGetAccessTable(This);

        //allocate access table
        Size = (RTL_NUMBER_OF(T_GeneralAccessValues) + (SIZE_T)This->dwAccessMax) * sizeof(SI_ACCESS);
        This->AccessTable = (PSI_ACCESS)supHeapAlloc(Size);
        if (This->AccessTable == NULL) {
            hResult = HRESULT_FROM_WIN32(GetLastError());
            break;
        }

        //copy object specific access table if it present
        if (TypeAccessTable && This->dwAccessMax) {

            RtlCopyMemory(This->AccessTable,
                TypeAccessTable,
                This->dwAccessMax * sizeof(SI_ACCESS));

        }

        if (This->ValidAccessMask & DELETE) {
            RtlCopyMemory(&This->AccessTable[This->dwAccessMax++],
                &T_GeneralAccessValues[0], sizeof(SI_ACCESS));
        }
        if (This->ValidAccessMask & READ_CONTROL) {
            RtlCopyMemory(&This->AccessTable[This->dwAccessMax++],
                &T_GeneralAccessValues[1], sizeof(SI_ACCESS));
        }
        if (This->ValidAccessMask & WRITE_DAC) {
            RtlCopyMemory(&This->AccessTable[This->dwAccessMax++],
                &T_GeneralAccessValues[2], sizeof(SI_ACCESS));
        }
        if (This->ValidAccessMask & WRITE_OWNER) {
            RtlCopyMemory(&This->AccessTable[This->dwAccessMax++],
                &T_GeneralAccessValues[3], sizeof(SI_ACCESS));
        }
        if (This->ValidAccessMask & SYNCHRONIZE) {
            RtlCopyMemory(&This->AccessTable[This->dwAccessMax++],
                &T_GeneralAccessValues[4], sizeof(SI_ACCESS));
        }
        hResult = S_OK;

    } while (FALSE);

    //cleanup
    if (hObject) This->CloseObjectMethod(Context, hObject);
    if (TypeInfo) {
        supHeapFree(TypeInfo);
    }
    return hResult;
}

/*
* propSecurityCreatePage
*
* Purpose:
*
* Create Security page.
*
*
* Page creation methods call sequence:
* AddRef->QueryInterface->GetObjectInformation->PropertySheetPageCallback.
*
* Page query info call sequence:
* PropertySheetPageCallback->GetObjectInformation->GetAccessRights->GetSecurity->MapGeneric.
*
* Page close call sequence:
* PropertySheetPageCallback->Release.
*
*/
HPROPSHEETPAGE propSecurityCreatePage(
    _In_ PROP_OBJECT_INFO* Context,
    _In_ POPENOBJECTMETHOD OpenObjectMethod,
    _In_opt_ PCLOSEOBJECTMETHOD CloseObjectMethod,
    _In_ ULONG psiFlags
)
{
    IObjectSecurity* psi;
    HPROPSHEETPAGE hPage;

    if (!propSecurityObjectSupported(Context->ObjectTypeIndex)) {
        return NULL;
    }

    psi = (IObjectSecurity*)supHeapAlloc(sizeof(IObjectSecurity));
    if (psi == NULL)
        return NULL;

    if (S_OK != propSecurityConstructor(
        psi,
        Context,
        OpenObjectMethod,
        CloseObjectMethod,
        psiFlags))
    {
        supHeapFree(psi);
        return NULL;
    }

    hPage = CreateSecurityPage((LPSECURITYINFO)psi); //-V1027
    if (hPage == NULL) {
        if (psi->AccessTable) {
            supHeapFree(psi->AccessTable);
        }
        supHeapFree(psi);
    }

    return hPage;
}
