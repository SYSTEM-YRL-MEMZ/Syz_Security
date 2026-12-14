// ============================================================================
//  Syz Security 0.5.2_test — driver/SyzKernel.c
//  内核驱动：提供内核级事件通道，向用户态实时防护推送进程创建事件
//
//  [1] 设备 \Device\SyzKernel + 符号链接 \DosDevices\SyzKernel
//  [2] IOCTL 0x800 PING / 0x801 SET_PID / 0x802 GET_EVENT
//  [3] PsSetCreateProcessNotifyRoutineEx 捕获进程创建，路径来自 ImageFileName
//  [4] 环形事件队列（128 条），无动态内存，中断/DPC 安全
//
//  注意：驱动未签名，需开启测试签名（testsigning）并重启后才能加载。
// ============================================================================
#include <ntddk.h>

#define SYZ_DEVICE_NAME   L"\\Device\\SyzKernel"
#define SYZ_LINK_NAME     L"\\DosDevices\\SyzKernel"
#define SYZ_MAGIC         0x5A59535AUL          // 'ZYSZ'

#define SYZ_IOCTL_PING      0x800
#define SYZ_IOCTL_SET_PID   0x801
#define SYZ_IOCTL_GET_EVENT 0x802

#define SYZ_RING_SIZE 128
#define SYZ_PATH_CHARS 512

typedef struct _SYZ_EVENT {
    ULONG type;                 // 1 = 文件写（本驱动暂不产生） 2 = 进程创建
    ULONG pid;
    WCHAR path[SYZ_PATH_CHARS];
} SYZ_EVENT, *PSYZ_EVENT;

static PDEVICE_OBJECT g_device = NULL;
static KSPIN_LOCK     g_lock;
static SYZ_EVENT      g_ring[SYZ_RING_SIZE];
static volatile LONG  g_head = 0;     // 写入位置
static volatile LONG  g_tail = 0;     // 读取位置
static KEVENT         g_dataEvent;
static volatile LONG  g_userPid = 0;
static BOOLEAN        g_notifyRegistered = FALSE;

// ------------------------------------------------------------ 事件入队 ----
static VOID SyzQueueEvent(ULONG type, ULONG pid, PCUNICODE_STRING path)
{
    KIRQL irql;
    LONG head, next;

    if (!path || path->Length == 0) return;

    KeAcquireSpinLock(&g_lock, &irql);

    head = g_head;
    next = (head + 1) % SYZ_RING_SIZE;
    if (next == g_tail) {
        // 队列满：丢弃最旧一条
        g_tail = (g_tail + 1) % SYZ_RING_SIZE;
    }

    RtlZeroMemory(&g_ring[head], sizeof(SYZ_EVENT));
    g_ring[head].type = type;
    g_ring[head].pid = pid;

    {
        USHORT chars = path->Length / sizeof(WCHAR);
        if (chars >= SYZ_PATH_CHARS) chars = SYZ_PATH_CHARS - 1;
        RtlCopyMemory(g_ring[head].path, path->Buffer, chars * sizeof(WCHAR));
        g_ring[head].path[chars] = L'\0';
    }

    g_head = next;

    KeReleaseSpinLock(&g_lock, irql);

    KeSetEvent(&g_dataEvent, IO_NO_INCREMENT, FALSE);
}

// -------------------------------------------------------- 进程创建回调 ----
static VOID SyzProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    if (!CreateInfo) return;                       // 进程退出，忽略
    if (ProcessId == NULL || (ULONG)(ULONG_PTR)ProcessId <= 4) return;
    if (!CreateInfo->ImageFileName) return;

    // 只关心有镜像的进程（排除系统最小进程）
    if (CreateInfo->ImageFileName->Length == 0) return;

    SyzQueueEvent(2, (ULONG)(ULONG_PTR)ProcessId, CreateInfo->ImageFileName);
}

// -------------------------------------------------------------- IOCTL -----
static NTSTATUS SyzIoctl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {

    case SYZ_IOCTL_PING:
        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG)) {
            *(PULONG)Irp->AssociatedIrp.SystemBuffer = SYZ_MAGIC;
            info = sizeof(ULONG);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case SYZ_IOCTL_SET_PID:
        if (stack->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG)) {
            InterlockedExchange(&g_userPid, (LONG)*(PULONG)Irp->AssociatedIrp.SystemBuffer);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case SYZ_IOCTL_GET_EVENT: {
        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(SYZ_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        ULONG timeoutMs = 1000;
        if (stack->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG)) {
            timeoutMs = *(PULONG)Irp->AssociatedIrp.SystemBuffer;
            if (timeoutMs > 5000) timeoutMs = 5000;
        }

        // 有数据直接取，没有则等待
        for (;;) {
            KIRQL irql;
            LONG tail;

            KeAcquireSpinLock(&g_lock, &irql);
            tail = g_tail;
            if (g_head != g_tail) {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &g_ring[tail], sizeof(SYZ_EVENT));
                g_tail = (tail + 1) % SYZ_RING_SIZE;
                KeReleaseSpinLock(&g_lock, irql);
                info = sizeof(SYZ_EVENT);
                status = STATUS_SUCCESS;
                break;
            }
            KeReleaseSpinLock(&g_lock, irql);

            if (timeoutMs == 0) {
                status = STATUS_NO_MORE_ENTRIES;
                break;
            }

            {
                LARGE_INTEGER wait;
                wait.QuadPart = -((LONGLONG)timeoutMs * 10000LL);
                KeClearEvent(&g_dataEvent);
                NTSTATUS w = KeWaitForSingleObject(&g_dataEvent, Executive, KernelMode, FALSE, &wait);
                if (!NT_SUCCESS(w)) {
                    status = STATUS_TIMEOUT;
                    break;
                }
                // 醒来后继续循环取数据；若被其他读者取走会再次等待
            }
            timeoutMs = 0;   // 只等一次，避免无限挂起
        }
        break;
    }

    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

// ------------------------------------------------------------ 卸载 --------
static VOID SyzUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING link;

    if (g_notifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(SyzProcessNotify, TRUE);
        g_notifyRegistered = FALSE;
    }

    RtlInitUnicodeString(&link, SYZ_LINK_NAME);
    IoDeleteSymbolicLink(&link);

    if (g_device) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }

    DbgPrint("SyzKernel: unloaded\n");
}

// ------------------------------------------------------------ 入口 --------
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING devName, linkName;
    PDEVICE_OBJECT device = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeSpinLock(&g_lock);
    KeInitializeEvent(&g_dataEvent, NotificationEvent, FALSE);
    g_head = g_tail = 0;

    RtlInitUnicodeString(&devName, SYZ_DEVICE_NAME);

    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(status)) {
        DbgPrint("SyzKernel: IoCreateDevice failed 0x%X\n", status);
        return status;
    }

    device->Flags |= DO_BUFFERED_IO;
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    g_device = device;

    RtlInitUnicodeString(&linkName, SYZ_LINK_NAME);
    status = IoCreateSymbolicLink(&linkName, &devName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("SyzKernel: IoCreateSymbolicLink failed 0x%X\n", status);
        IoDeleteDevice(device);
        g_device = NULL;
        return status;
    }

    // [修改点] 原来把 IRP_MJ_CREATE/CLOSE 置 NULL 会让用户态 CreateFile 直接蓝屏，
    // 这里保留 I/O 管理器默认处理，只接管 DEVICE_CONTROL。
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SyzIoctl;
    DriverObject->DriverUnload = SyzUnload;

    // 进程创建通知（要求驱动节区带 /INTEGRITYCHECK，失败不影响 IOCTL）
    status = PsSetCreateProcessNotifyRoutineEx(SyzProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_notifyRegistered = TRUE;
    } else {
        DbgPrint("SyzKernel: PsSetCreateProcessNotifyRoutineEx failed 0x%X\n", status);
    }

    DbgPrint("SyzKernel: loaded\n");
    return STATUS_SUCCESS;
}