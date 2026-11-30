// 暴力摩托 30 周年纪念版 · 独立修改器（v2）
// 只修改游戏运行时内存，不改动 RoadRash95.exe 与存档。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows.Forms;

[StructLayout(LayoutKind.Sequential)]
struct MEMORY_BASIC_INFORMATION
{
    public IntPtr BaseAddress;
    public IntPtr AllocationBase;
    public uint AllocationProtect;
    public IntPtr RegionSize;
    public uint State;
    public uint Protect;
    public uint Type;
}

static class Native
{
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress,
        out MEMORY_BASIC_INFORMATION lpBuffer, IntPtr dwLength);

    [DllImport("user32.dll")]
    public static extern short GetAsyncKeyState(int vKey);
    public const uint PROCESS_VM_OPERATION = 0x0008;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_VM_WRITE = 0x0020;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;

    public const uint MEM_COMMIT = 0x1000;
    public const uint MEM_RESERVE = 0x2000;
    public const uint MEM_RELEASE = 0x8000;
    public const uint PAGE_EXECUTE_READWRITE = 0x40;
    public const uint PAGE_READWRITE = 0x04;
    public const uint PAGE_EXECUTE_READ = 0x20;

    public const uint TH32CS_SNAPMODULE = 0x00000008;
    public const uint TH32CS_SNAPMODULE32 = 0x00000010;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct MODULEENTRY32
    {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExePath;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out IntPtr read);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out IntPtr written);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, IntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, IntPtr size, uint freeType);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualProtectEx(IntPtr h, IntPtr addr, IntPtr size, uint newProtect, out uint oldProtect);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern bool Module32First(IntPtr snap, ref MODULEENTRY32 entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern bool Module32Next(IntPtr snap, ref MODULEENTRY32 entry);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes,
        IntPtr dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out IntPtr lpThreadId);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateProcessW(string lpApplicationName, string lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles,
        uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint ResumeThread(IntPtr hThread);

    // 调试器方式启动：在加载器完成重定位之前拿到进程，注入后再放行
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WaitForDebugEvent(byte[] lpDebugEvent, uint dwMilliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ContinueDebugEvent(uint dwProcessId, uint dwThreadId, uint dwContinueStatus);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DebugActiveProcessStop(uint dwProcessId);

    // 挂起进程的模块列表尚未建立，Toolhelp 快照会返回 299；改从 PEB 读取 ImageBaseAddress
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2a;
        public IntPtr Reserved2b;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(IntPtr h, int infoClass, out IntPtr info,
        int infoLen, out int retLen);

    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    public static extern int NtQueryInformationProcessPbi(IntPtr h, int infoClass,
        ref PROCESS_BASIC_INFORMATION info, int infoLen, out int retLen);
}

// 车手数输入框：点击框外任意位置（含空白处、标签、窗口标题栏）即视为编辑完成
class ClickOutsideCommit : IMessageFilter
{
    readonly Control _box;
    readonly EventHandler _commit;

    public ClickOutsideCommit(Control box, EventHandler commit) { _box = box; _commit = commit; }

    public bool PreFilterMessage(ref Message m)
    {
        // 左/右键按下、双击、非客户区按下
        if (m.Msg == 0x0201 || m.Msg == 0x0204 || m.Msg == 0x0203 || m.Msg == 0x0206 ||
            m.Msg == 0x00A1 || m.Msg == 0x00A4 || m.Msg == 0x00A7)
        {
            Point p = Control.MousePosition;
            if (!_box.RectangleToScreen(_box.ClientRectangle).Contains(p))
                _commit(null, EventArgs.Empty);
        }
        return false;
    }
}

class TrainerForm : Form
{
    // 游戏内偏移（相对 RoadRash95.exe 基址）
    const uint OFF_PLAYER_GLOBAL = 0x1A69EC;
    const uint OFF_CRASH1 = 0x13B60;   // 摔车初始化 A
    const uint OFF_CRASH2 = 0x14320;   // 摔车初始化 B
    const uint OFF_CRASH3 = 0x14115;   // AI 撞击/攻击时直接把目标设为摔车
    const uint OFF_UPDATE = 0x12DFA;   // 每帧摔车状态判定
    const uint OFF_DMG = 0x18FA7;      // 攻击伤害计算
    const uint OFF_HAND = 0x1939E;     // 攻击命中距离判定（cmp ecx,0x40）
    const uint OFF_SIDE = 0x1938B;     // 攻击方向侧判定（jne 直接失败）
    const uint OFF_LAT = 0x193CA;      // 横向命中距离判定（shl ecx,0xc）
    const uint OFF_GALE1 = 0x1325F;    // 撞击时按冲量削减前进速度（sub [edi+0xec],eax）
    const uint OFF_GALE2 = 0x140A7;    // 车辆碰撞回调里把速度乘 0.75（mov [edi+0xec],ecx）
    const uint OFF_GALE5 = 0x132D6;    // 追尾时按冲量改写前进速度
    const uint OFF_GALE6 = 0x132EF;    // 另一种撞击模式下的速度改写
    const uint OFF_RUN = 0x13428;      // 骑手物理更新收尾（在此调用伤害函数把车手撞下车）
    const uint OFF_SURF = 0x4CB9E;     // 每帧速度更新里读取地表阻力系数（movsx eax,byte [eax+0x596618]）
    const uint OFF_PAIR = 0x48B1C;     // 配对解算入口（cmp [edi+0x144],esi）
    const uint OFF_BIKE_CAR = 0x12E07; // 摩托车碰撞回调里的对象类型判断（cmp [ebx+0xc4],2）
    const uint OFF_RIDER_CAR = 0x13F90;// 骑手碰撞体回调里的对象类型判断（cmp [esi+0xc4],2）
    const uint OFF_CAR_CB = 0x6A600;   // 汽车被撞回调（会设置 0xF0 帧后让汽车消失的计时器）
    const uint OFF_SNDREADY = 0x28BF6; // 播放函数的第一个“样本未就绪”早退分支
    const uint OFF_FARADV = 0x15D55;   // 远端模拟：add [biker+0x1c],edi（推进赛道坐标）

    // 代码洞段偏移
    const int CAVE_CRASH1 = 0;
    const int CAVE_CRASH2 = 54;
    const int CAVE_CRASH3 = 109;
    const int CAVE_UPDATE = 173;
    const int CAVE_DMG = 262;
    const int CAVE_DMG2 = 400;   // 重写的伤害钩子（额外记录被击中的目标）
    const int CAVE_HAND = 464;   // 超级手：玩家攻击时放宽纵向命中距离
    const int CAVE_SIDE = 520;   // 超级手：玩家攻击时忽略左右方向限制
    const int CAVE_LAT = 576;    // 超级手：玩家攻击时放大横向命中距离
    const int CAVE_GALE1 = 624;  // 疾风步：忽略撞击冲量带来的减速
    const int CAVE_GALE2 = 696;  // 疾风步：忽略车辆碰撞回调里的 0.75 倍减速
    const int CAVE_GALE5 = 752;  // 疾风步：忽略追尾冲量对速度的改写
    const int CAVE_GALE6 = 816;  // 疾风步：忽略另一撞击模式的速度改写
    const int CAVE_RUN = 2048;   // 大运：每帧末在游戏线程内处理撞下车与汽车抛飞
    const int CAVE_SURF = 1024;  // 疾风步：玩家任何路面都按赛道阻力处理
    const int CAVE_CARPAIR = 1100;  // 大运：玩家撞汽车时短路配对解算
    const int CAVE_CARBIKE = 1240;  // 大运：玩家摩托车忽略汽车撞击
    const int CAVE_CARRIDER = 1360; // 大运：玩家骑手碰撞体忽略汽车撞击
    const int CAVE_CARCB = 1470;    // 大运：跳过汽车“被撞后消失”回调
    const int CAVE_SNDREADY = 1900; // 测试：对 0x14 句柄跳过样本就绪检查
    const int CAVE_FARADV = 2900;   // 超级拳：远端推进时把被淘汰车手的推进量清零

    // 数据槽
    const int DATA_NF = 324;
    const int DATA_MULT = 328;
    const int DATA_CNT_C = 332;
    const int DATA_CNT_A = 336;
    const int DATA_P1 = 340;
    const int DATA_O1 = 344;
    const int DATA_P2 = 348;
    const int DATA_O2 = 352;
    const int DATA_P3 = 356;
    const int DATA_O3 = 360;
    const int DATA_P4 = 364;
    const int DATA_O4 = 368;
    const int DATA_CACHE = 372;
    const int DATA_SIZE = 56;
    const int DATA_TGT = 380;      // 玩家最近命中的目标 biker
    const int DATA_RETDMG2 = 384;  // 伤害钩子返回地址
    const int DATA_HAND = 616;     // 超级手开关（0 原始距离 / 1 放大）
    const int DATA_GALE = 960;     // 疾风步开关（0 正常减速 / 1 撞击不减速）
    const int DATA_GHOST = 964;    // 撞击标记（车辆碰撞回调置 1，由后台线程补齐锁定初值）
    const int DATA_GLOCK = 968;    // 横向锁定剩余帧数
    const int DATA_GLAT = 972;     // 锁定的横向位置
    const int DATA_RUN = 976;      // 大运开关
    const int DATA_KNOCK = 980;    // 待撞下车的车手对象指针（0 表示无）
    const int DATA_BIKE = 984;     // 玩家车辆对象指针（碰撞回调里记录）
    const int DATA_CAR = 988;      // 待抛飞的汽车对象（0 表示无）
    const int DATA_CARLOCK = 992;  // 汽车抛飞锁（1 表示正在抛飞，禁止重复触发）
    const int DATA_CARSOUND = 996; // 本次撞车音效是否已播放
    const int DATA_CARZ = 1520;    // 抛飞汽车起始高度
    const int DATA_CARP = 1524;    // 抛飞进度（帧）
    const int DATA_CARTAB = 1536;  // 抛飞高度偏移表（CAR_STEPS × 4 字节）
    const int CAR_STEPS = 40;
    const int ELIM_HASH_BITS = 16;
    const int ELIM_HASH_SIZE = 1 << ELIM_HASH_BITS;
    const int ELIM_HASH_MASK = ELIM_HASH_SIZE - 1;
    const int CAVE_SIZE = 4096;

    const uint P_PLAYER = 0xAB12CD34;
    const uint P_NF = 0xAB12CD35;
    const uint P_MULT = 0xAB12CD36;
    const uint P_RET1 = 0xAB12CD37;
    const uint P_RET2 = 0xAB12CD38;
    const uint P_RET3 = 0xAB12CD39;
    const uint P_RET4 = 0xAB12CD3A;
    const uint P_RET5 = 0xAB12CD3B;
    const uint P_SKIPC = 0xAB12CD3C;
    const uint P_CNT_C = 0xAB12CD3E;
    const uint P_CNT_A = 0xAB12CD3F;
    const uint P_TABLE = 0xAB12CD40;
    const uint P_RETDMG = 0xAB12CD42;
    const uint P_P1 = 0xAB12CD50;
    const uint P_O1 = 0xAB12CD51;
    const uint P_P2 = 0xAB12CD52;
    const uint P_O2 = 0xAB12CD53;
    const uint P_P3 = 0xAB12CD54;
    const uint P_O3 = 0xAB12CD55;
    const uint P_P4 = 0xAB12CD56;
    const uint P_O4 = 0xAB12CD57;
    const uint P_CACHE = 0xAB12CD58;

    static readonly byte[] CaveBlob = new byte[] {
        0x89, 0x0D, 0x51, 0xCD, 0x12, 0xAB, 0xFF, 0x05, 0x50, 0xCD, 0x12, 0xAB, 0xA1, 0x35, 0xCD, 0x12,
        0xAB, 0x85, 0xC0, 0x74, 0x14, 0xA1, 0x58, 0xCD, 0x12, 0xAB, 0x85, 0xC0, 0x74, 0x0B, 0x39, 0xC1,
        0x75, 0x07, 0xFF, 0x05, 0x3E, 0xCD, 0x12, 0xAB, 0xC3, 0x55, 0x89, 0xE5, 0x83, 0xEC, 0x34, 0xB8,
        0x37, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0x89, 0x0D, 0x53, 0xCD, 0x12, 0xAB, 0xFF, 0x05, 0x52, 0xCD,
        0x12, 0xAB, 0xA1, 0x35, 0xCD, 0x12, 0xAB, 0x85, 0xC0, 0x74, 0x16, 0xA1, 0x58, 0xCD, 0x12, 0xAB,
        0x85, 0xC0, 0x74, 0x0D, 0x39, 0xC1, 0x75, 0x09, 0xFF, 0x05, 0x3E, 0xCD, 0x12, 0xAB, 0xC2, 0x08,
        0x00, 0x55, 0x89, 0xE5, 0x51, 0x53, 0xB8, 0x38, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0xA3, 0x55, 0xCD,
        0x12, 0xAB, 0xFF, 0x05, 0x54, 0xCD, 0x12, 0xAB, 0x50, 0x51, 0x52, 0x8B, 0x15, 0x58, 0xCD, 0x12,
        0xAB, 0x85, 0xD2, 0x74, 0x14, 0x39, 0xD0, 0x75, 0x10, 0x5A, 0x59, 0x58, 0xFF, 0x05, 0x3E, 0xCD,
        0x12, 0xAB, 0xB8, 0x3C, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0x5A, 0x59, 0x58, 0xC7, 0x80, 0xF4, 0x02,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x39, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0x89, 0x3D, 0x57,
        0xCD, 0x12, 0xAB, 0xFF, 0x05, 0x56, 0xCD, 0x12, 0xAB, 0xA1, 0x35, 0xCD, 0x12, 0xAB, 0x85, 0xC0,
        0x74, 0x2D, 0xA1, 0x58, 0xCD, 0x12, 0xAB, 0x85, 0xC0, 0x74, 0x24, 0x39, 0xC7, 0x75, 0x20, 0x83,
        0xBF, 0xF4, 0x02, 0x00, 0x00, 0x00, 0x74, 0x10, 0xC7, 0x87, 0xF4, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xFF, 0x05, 0x3E, 0xCD, 0x12, 0xAB, 0xB8, 0x3A, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0x83,
        0xBF, 0xF4, 0x02, 0x00, 0x00, 0x00, 0x75, 0x07, 0xB8, 0x3A, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0xB8,
        0x3B, 0xCD, 0x12, 0xAB, 0xFF, 0xE0, 0x0F, 0xAF, 0x04, 0xB5, 0x40, 0xCD, 0x12, 0xAB, 0x8B, 0x0D,
        0x58, 0xCD, 0x12, 0xAB, 0x85, 0xC9, 0x74, 0x22, 0x39, 0xCF, 0x75, 0x1E, 0x8B, 0x0D, 0x36, 0xCD,
        0x12, 0xAB, 0x83, 0xF9, 0x01, 0x7E, 0x13, 0x83, 0xF9, 0x0A, 0x7E, 0x05, 0xB9, 0x0A, 0x00, 0x00,
        0x00, 0x0F, 0xAF, 0xC1, 0xFF, 0x05, 0x3F, 0xCD, 0x12, 0xAB, 0xBA, 0x42, 0xCD, 0x12, 0xAB, 0xFF,
        0xE2,
    };

    struct PatchSite
    {
        public uint Rva;
        public int Len;
        public int CaveOff;
        public byte[] Expect;
        public int StableLen;
        public uint AbsRva;
        public PatchSite(uint rva, int len, int caveOff, byte[] expect)
            : this(rva, len, caveOff, expect, expect.Length, 0) { }
        public PatchSite(uint rva, int len, int caveOff, byte[] expect, int stableLen, uint absRva)
        { Rva = rva; Len = len; CaveOff = caveOff; Expect = expect; StableLen = stableLen; AbsRva = absRva; }
    }

    static readonly PatchSite[] Sites = new PatchSite[] {
        new PatchSite(OFF_CRASH1, 6, CAVE_CRASH1, new byte[]{0x55,0x8B,0xEC,0x83,0xEC,0x34}),
        new PatchSite(OFF_CRASH2, 5, CAVE_CRASH2, new byte[]{0x55,0x8B,0xEC,0x51,0x53}),
        new PatchSite(OFF_CRASH3, 10, CAVE_CRASH3, new byte[]{0xC7,0x80,0xF4,0x02,0x00,0x00,0x01,0x00,0x00,0x00}),
        new PatchSite(OFF_UPDATE, 7, CAVE_UPDATE, new byte[]{0x83,0xBF,0xF4,0x02,0x00,0x00,0x00}),
        new PatchSite(OFF_DMG, 8, CAVE_DMG2, new byte[]{0x0F,0xAF,0x04,0xB5,0x30,0x09,0x59,0x00}, 4, 0x190930),
        // 攻击命中纵向距离：玩家开超级手时放宽到 0x400（16 倍）
        new PatchSite(OFF_HAND, 5, CAVE_HAND, new byte[]{0x83,0xF9,0x40,0x7D,0x48}, 3, 0),
        // 左右方向限制：玩家开超级手时两侧都能打
        new PatchSite(OFF_SIDE, 5, CAVE_SIDE, new byte[]{0x75,0x5E,0x8B,0x43,0x1C}, 5, 0),
        // 横向命中距离：玩家开超级手时放宽到 8 倍
        new PatchSite(OFF_LAT, 5, CAVE_LAT, new byte[]{0xC1,0xE1,0x0C,0x3B,0xC1}, 5, 0),
        // 疾风步：撞击冲量不再削减玩家前进速度
        new PatchSite(OFF_GALE1, 6, CAVE_GALE1, new byte[]{0x29,0x87,0xEC,0x00,0x00,0x00}, 6, 0),
        // 疾风步：车辆碰撞回调不再把玩家速度乘 0.75
        new PatchSite(OFF_GALE2, 6, CAVE_GALE2, new byte[]{0x89,0x8F,0xEC,0x00,0x00,0x00}, 6, 0),
        // 疾风步：追尾/撞击不改写玩家前进速度
        new PatchSite(OFF_GALE5, 6, CAVE_GALE5, new byte[]{0x89,0x87,0xEC,0x00,0x00,0x00}, 6, 0),
        new PatchSite(OFF_GALE6, 6, CAVE_GALE6, new byte[]{0x89,0x87,0xEC,0x00,0x00,0x00}, 6, 0),
        // 大运：每帧末在游戏线程里调用伤害函数，把待处理车手撞下车
        new PatchSite(OFF_RUN, 5, CAVE_RUN, new byte[]{0x8B,0x4D,0xFC,0x5F,0x5E}, 5, 0),
        // 疾风步：玩家读取地表阻力系数时强制用赛道值（0），任何路面都不额外限速/减速
        new PatchSite(OFF_SURF, 7, CAVE_SURF, new byte[]{0x0F,0xBE,0x80,0x18,0x66,0x59,0x00}, 3, 0x196618),
        // 大运：玩家与汽车配对时直接返回，并记录汽车，供抛飞使用
        new PatchSite(OFF_PAIR, 6, CAVE_CARPAIR, new byte[]{0x39,0xB7,0x44,0x01,0x00,0x00}, 6, 0),
        // 大运：玩家摩托车回调里跳过汽车的伤害/顶起/侧向
        new PatchSite(OFF_BIKE_CAR, 7, CAVE_CARBIKE, new byte[]{0x83,0xBB,0xC4,0x00,0x00,0x00,0x02}, 7, 0),
        // 大运：玩家骑手碰撞体回调里跳过汽车的 0.75 掉速/侧向
        new PatchSite(OFF_RIDER_CAR, 7, CAVE_CARRIDER, new byte[]{0x83,0xBE,0xC4,0x00,0x00,0x00,0x02}, 7, 0),
        // 大运：跳过汽车的“被撞后 0xF0 帧消失”回调，避免抛飞中汽车被移除
        new PatchSite(OFF_CAR_CB, 5, CAVE_CARCB, new byte[]{0xA0,0x59,0x80,0x61,0x00}, 1, 0x218059),
        // 超级拳：远端模式下不再推进被淘汰车手的坐标
        new PatchSite(OFF_FARADV, 6, CAVE_FARADV, new byte[]{0x01,0xBE,0x08,0x03,0x00,0x00}),
    };

    // 警察抓人距离判定：cmp eax, 0x50 的立即数改成 0，距离永远达不到，就不会被抓
    static readonly uint[] CatchDistImm = new uint[] { 0x17F09, 0x1A155 };
    // 车况为 0 时触发被抓的分支：jne → jmp，永远走“车况正常”的路径
    static readonly uint[] CatchStateJne = new uint[] { 0x17CCC, 0x17EFA, 0x17D36, 0x1A146, 0x19F7B };
    // 真正的抓捕调用点：0x419A80 处 call（模式 4 + 180 帧倒计时）
    const uint OFF_BUST_CALL = 0x19A80;
    static readonly byte[] BustCallOrig = new byte[] { 0xE8, 0x7C, 0xBF, 0xFE, 0xFF };
    static readonly byte[] BustCallNop = new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90 };
    // 旧版本（v34 附近）在 0x2BE30 装过警察拦截钩子，附加时先还原掉
    const uint OFF_OLD_BUST = 0x2BE30;
    static readonly byte[] OldBustOrig = new byte[] { 0x53, 0x8B, 0xD9, 0xE8, 0xAD, 0x80, 0xFD, 0xFF };

    // 玩家车辆目录（来自参考修改器内置 bike-catalogue.txt：游戏车辆编号 / 价格 / 名称）
    static readonly int[] BikeIdx = new int[] { 4, 1, 2, 0, 3, 14, 13, 12, 10, 11, 6, 8, 5, 9, 7 };
    static readonly int[] BikePrice = new int[] { 2999, 3249, 3497, 4495, 5489, 6994, 9199, 11988, 13796, 16875, 18999, 21789, 29998, 34888, 40000 };
    static readonly string[] BikeName = new string[] {
        "125cc Perro Pico",
        "400cc Corsair Swallow",
        "250cc Kamikaze ZYX 250",
        "450cc Banzai Sport 450",
        "500cc Killer Rat",
        "600cc Stiletto Aggressore",
        "250cc Perro Grande",
        "750cc Kamikaze ZYX 750",
        "750cc Diablo Vampiro",
        "1000cc DMG M10",
        "600cc Corsair Raven N",
        "750cc Kamikaze ZYX 750N",
        "750/1100cc Banzai Super Sport",
        "900cc Stiletto Assassino N",
        "1000cc Diablo Vipera N"
    };

    CheckBox chkNeverFall, chkNitro, chkNitroCd, chkWeapon, chkCond, chkNoBust, chkDownOut, chkHand, chkGale, chkTruck;
    RadioButton rdoClub, rdoWhip;
    ComboBox cmbWalk, cmbBike;
    TrackBar trkRegen;
    Label lblRegen;
    bool _nitroFreeze, _nitroNoCd, _autoWeapon, _pinCond, _downOut, _superHand, _gale, _runOver;
    // 大运：撞击后短暂锁住玩家横向位置（只读辅助，不改游戏代码流程）
    bool _ghostActive;
    uint _ghostBiker;
    int _ghostB28;
    DateTime _ghostUntil = DateTime.MinValue;
    DateTime _lastGhostLog = DateTime.MinValue;
    DateTime[] _runCooldown = new DateTime[256];
    DateTime _lastRunCall = DateTime.MinValue;
    DateTime _lastJump = DateTime.MinValue;
    DateTime _lastSkip = DateTime.MinValue;
    DateTime _lastCarScan = DateTime.MinValue;
    DateTime _lastHitLog = DateTime.MinValue;
    // 大运：汽车抛飞
    DateTime _lastPartnerLog = DateTime.MinValue;
    // 疾风步：Shift 起跳（冲量 + 重力逐帧推进）
    bool _jumpActive;
    uint _jumpP;
    int _jumpVel;
    int _regenMult;
    int _weaponType = 1; // 1 = 棍棒，2 = 鞭子
    DateTime _lastCondLog = DateTime.MinValue;
    uint _nitroLock, _nitroPlayer;
    TrackBar trkAttack, trkLanes;
    NumericUpDown numRacers;
    Label lblMult, lblStatus, lblCounters, lblInfo, lblLanes, lblRacers;
    int _laneMult = 1;
    int _racerAi = 14;
    bool _racerInjected;
    int _racerInjectedV;
    bool _racerFailLogged;
    bool _suspendedLaunch;
    bool _racerBaked;
    string _modExePath;
    uint _bikeSlotAddr;
    int _playerBike = -1;
    bool _bikeLogged;
    bool _bikeFieldLogged;
    uint _bikeProfileBuf;
    uint _bikeForcedPlayer;
    int _bikeForcedModel = -1;
    uint _roadStub;
    int _roadStubW;
    System.Collections.Generic.Dictionary<uint, int[]> _laneBackup = new System.Collections.Generic.Dictionary<uint, int[]>();
    uint _lanePlayer;
    DateTime _lastLaneScan = DateTime.MinValue;
    Button btnInstall, btnUninstall;
    Timer timer, hkTimer;
    bool _hkF8, _hkTab;

    uint _pid;
    IntPtr _proc = IntPtr.Zero;
    uint _base;
    uint _cave;
    bool _attached;
    uint _triedPid;
    string _log;
    string _lastErr = "";
    DateTime _lastTry = DateTime.MinValue;

    // 诊断
    System.Threading.Thread _diag;
    uint _lastPlayer, _lastState = 0xFFFFFFFF, _lastCntC, _lastCntA, _prevSpeed;
    string _ring1 = "", _ring2 = "", _ring3 = "";
    uint _lastNf = 0xFFFFFFFF, _lastMt = 0xFFFFFFFF, _lastP1 = 0, _lastP2 = 0, _lastP3 = 0;
    bool _seen1, _seen2, _seen3, _seen4;
    uint _lastCache;
    uint _elimTable;
    byte[] _elimZero = new byte[ELIM_HASH_SIZE * 4];
    Dictionary<uint, DateTime> _hitAt = new Dictionary<uint, DateTime>();
    HashSet<uint> _elim = new HashSet<uint>();
    uint _lastHitSeen;
    DateTime _lastPlayerAttack = DateTime.MinValue;

    public TrainerForm()
    {
        _log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "RoadRashTrainer.log");
        Text = "暴力摩托 30周年纪念版 · 修改器";
        Font = new Font("Microsoft YaHei UI", 9f);
        ClientSize = new Size(480, 662);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;

        chkNeverFall = new CheckBox();
        chkNeverFall.Text = "永不摔车（玩家不会被打下车 / 撞下车）";
        chkNeverFall.Location = new Point(24, 20);
        chkNeverFall.Size = new Size(420, 26);
        chkNeverFall.Checked = true;
        chkNeverFall.CheckedChanged += (s, e) => PushConfig();

        Label lbl = new Label();
        lbl.Text = "攻击力倍数（伤害/踢击冲量）：";
        lbl.Location = new Point(24, 64);
        lbl.Size = new Size(180, 24);

        trkAttack = new TrackBar();
        trkAttack.Minimum = 1;
        trkAttack.Maximum = 10;
        trkAttack.TickFrequency = 1;
        trkAttack.Value = 4;
        trkAttack.Location = new Point(200, 52);
        trkAttack.Size = new Size(190, 45);
        trkAttack.ValueChanged += (s, e) => PushConfig();

        lblMult = new Label();
        lblMult.Text = "×4";
        lblMult.Location = new Point(396, 64);
        lblMult.Size = new Size(60, 24);

        chkNitro = new CheckBox();
        chkNitro.Text = "氮气使用不消耗次数";
        chkNitro.Location = new Point(24, 104);
        chkNitro.Size = new Size(220, 26);
        chkNitro.Checked = true;
        chkNitro.CheckedChanged += (s2, e2) => PushConfig();

        chkNoBust = new CheckBox();
        chkNoBust.Text = "警察抓不到我";
        chkNoBust.Location = new Point(250, 104);
        chkNoBust.Size = new Size(210, 26);
        chkNoBust.Checked = true;
        chkNoBust.CheckedChanged += (s2, e2) => PushConfig();

        chkWeapon = new CheckBox();
        chkWeapon.Text = "自动获得武器";
        chkWeapon.Location = new Point(24, 132);
        chkWeapon.Size = new Size(200, 26);
        chkWeapon.Checked = true;
        chkWeapon.CheckedChanged += (s2, e2) => PushConfig();

        chkNitroCd = new CheckBox();
        chkNitroCd.Text = "氮气无冷却（随时可再喷）";
        chkNitroCd.Location = new Point(250, 132);
        chkNitroCd.Size = new Size(210, 26);
        chkNitroCd.CheckedChanged += (s2, e2) => PushConfig();

        rdoClub = new RadioButton();
        rdoClub.Text = "棍棒";
        rdoClub.Location = new Point(44, 158);
        rdoClub.Size = new Size(90, 24);
        rdoClub.Checked = true;
        rdoClub.CheckedChanged += (s2, e2) => PushConfig();

        rdoWhip = new RadioButton();
        rdoWhip.Text = "鞭子";
        rdoWhip.Location = new Point(150, 158);
        rdoWhip.Size = new Size(90, 24);
        rdoWhip.CheckedChanged += (s2, e2) => PushConfig();

        chkCond = new CheckBox();
        chkCond.Text = "车况与血量上限不下降";
        chkCond.Location = new Point(250, 156);
        chkCond.Size = new Size(210, 26);
        chkCond.Checked = true;
        chkCond.CheckedChanged += (s2, e2) => PushConfig();

        Label lblWalk = new Label();
        lblWalk.Text = "步行速度：";
        lblWalk.Location = new Point(24, 188);
        lblWalk.Size = new Size(90, 24);

        cmbWalk = new ComboBox();
        cmbWalk.DropDownStyle = ComboBoxStyle.DropDownList;
        cmbWalk.Items.AddRange(new object[] { "1 倍（默认）", "5 倍", "10 倍", "20 倍", "100 倍" });
        cmbWalk.SelectedIndex = 0;
        cmbWalk.Location = new Point(118, 184);
        cmbWalk.Size = new Size(130, 24);
        cmbWalk.SelectedIndexChanged += (s2, e2) => PushConfig();

        chkDownOut = new CheckBox();
        chkDownOut.Text = "超级拳（击倒会淘汰AI）";
        chkDownOut.Location = new Point(262, 184);
        chkDownOut.Size = new Size(210, 26);
        chkDownOut.Checked = true;
        chkDownOut.CheckedChanged += (s2, e2) => PushConfig();

        chkHand = new CheckBox();
        chkHand.Text = "超级手（攻击范围加大）";
        chkHand.Location = new Point(24, 214);
        chkHand.Size = new Size(220, 26);
        chkHand.Checked = true;
        chkHand.CheckedChanged += (s2, e2) => PushConfig();

        chkGale = new CheckBox();
        chkGale.Text = "疾风步（撞击/任何路面都不减速）";
        chkGale.Location = new Point(250, 214);
        chkGale.Size = new Size(214, 26);
        chkGale.Checked = true;
        chkGale.CheckedChanged += (s2, e2) => PushConfig();

        chkTruck = new CheckBox();
        chkTruck.Text = "大运（撞车手直接下车 / 撞汽车抛飞）";
        chkTruck.Location = new Point(24, 244);
        chkTruck.Size = new Size(430, 26);
        chkTruck.Checked = true;
        chkTruck.CheckedChanged += (s2, e2) => PushConfig();

        Label lblRegenCap = new Label();
        lblRegenCap.Text = "生命值回复速度：";
        lblRegenCap.Location = new Point(24, 288);
        lblRegenCap.Size = new Size(160, 24);

        trkRegen = new TrackBar();
        trkRegen.Minimum = 0;
        trkRegen.Maximum = 10;
        trkRegen.TickFrequency = 1;
        trkRegen.Value = 10;
        trkRegen.Location = new Point(170, 276);
        trkRegen.Size = new Size(220, 45);
        trkRegen.ValueChanged += (s2, e2) => PushConfig();

        lblRegen = new Label();
        lblRegen.Text = "×10";
        lblRegen.Location = new Point(396, 288);
        lblRegen.Size = new Size(70, 24);

        Label lblLaneCap = new Label();
        lblLaneCap.Text = "车道宽度倍数（高风险）：";
        lblLaneCap.Location = new Point(24, 324);
        lblLaneCap.Size = new Size(170, 24);

        trkLanes = new TrackBar();
        trkLanes.Minimum = 1;
        trkLanes.Maximum = 10;
        trkLanes.TickFrequency = 1;
        trkLanes.Value = 1;
        trkLanes.Location = new Point(190, 312);
        trkLanes.Size = new Size(190, 45);
        trkLanes.ValueChanged += (s2, e2) =>
        {
            _laneMult = trkLanes.Value;
            lblLanes.Text = "×" + _laneMult;
            RestoreLane();
            PushConfig();
            Log("路宽：×" + _laneMult + "（立即生效）");
        };

        lblLanes = new Label();
        lblLanes.Text = "×1";
        lblLanes.Location = new Point(386, 324);
        lblLanes.Size = new Size(60, 24);

        Label lblRacerCap = new Label();
        lblRacerCap.Text = "参赛车手数（1–10000）：";
        lblRacerCap.Location = new Point(24, 370);
        lblRacerCap.Size = new Size(190, 24);

        numRacers = new NumericUpDown();
        numRacers.Minimum = 1;
        numRacers.Maximum = 10000;
        numRacers.Increment = 1;
        numRacers.Value = 14;
        numRacers.Location = new Point(210, 366);
        numRacers.Size = new Size(90, 26);
        numRacers.ValueChanged += (s2, e2) => { lblRacers.Text = "人"; };
        EventHandler commitRacers = (s2, e2) =>
        {
            int v = (int)numRacers.Value;
            if (v == _racerAi) return;
            _racerAi = v;
            _racerFailLogged = false;
            SaveConfig();
            AutoApplyLauncher();
            if (_racerAi <= 14 && _racerInjected)
                Log("多车手：已注入 " + _racerInjectedV + " 人，需重启游戏才能恢复原版");
            else if (_racerAi > 150)
                Log("车手数量：" + _racerAi + " 人（超过 150 未经验证，可能卡顿或崩溃）");
            else
                Log("车手数量：" + _racerAi + " 人（下次启动生效）");
        };
        numRacers.Leave += commitRacers;
        numRacers.KeyDown += (s2, e2) => { if (e2.KeyCode == Keys.Enter) commitRacers(s2, e2); };
        Application.AddMessageFilter(new ClickOutsideCommit(numRacers, commitRacers));
        Deactivate += commitRacers;

        lblRacers = new Label();
        lblRacers.Text = "人";
        lblRacers.Location = new Point(306, 370);
        lblRacers.Size = new Size(60, 24);

        // 玩家车辆选择（15 辆，3 大类，含价格）
        Label lblBike = new Label();
        lblBike.Text = "玩家车辆：";
        lblBike.Location = new Point(24, 406);
        lblBike.Size = new Size(96, 24);

        cmbBike = new ComboBox();
        cmbBike.DropDownStyle = ComboBoxStyle.DropDownList;
        cmbBike.Items.Add("不强制（跟随游戏）");
        for (int i = 0; i < BikeName.Length; i++)
            cmbBike.Items.Add(BikeName[i] + "　价格 " + BikePrice[i]);
        cmbBike.SelectedIndex = 0;
        cmbBike.Location = new Point(118, 402);
        cmbBike.Size = new Size(338, 26);
        cmbBike.SelectedIndexChanged += (s2, e2) =>
        {
            _playerBike = cmbBike.SelectedIndex <= 0 ? -1 : BikeIdx[cmbBike.SelectedIndex - 1];
            _bikeLogged = false;
            SaveConfig();
            WritePlayerBike();
            if (_playerBike < 0)
                Log("玩家车辆：不强制");
            else
            {
                Log("玩家车辆：" + BikeName[cmbBike.SelectedIndex - 1] + "（价格 " + BikePrice[cmbBike.SelectedIndex - 1] + "，下一局生效）");
                if (_attached && _bikeSlotAddr == 0 && _racerInjected)
                    Log("玩家车辆：当前启动副本未启用车辆改写，请重新安装 Steam 启动器后启动游戏");
            }
        };

        btnInstall = new Button();
        btnInstall.Text = "安装 Steam 启动器";
        btnInstall.Location = new Point(24, 440);
        btnInstall.Size = new Size(220, 36);
        btnInstall.Click += (s2, e2) => InstallLauncher(false);

        btnUninstall = new Button();
        btnUninstall.Text = "卸载并还原游戏目录";
        btnUninstall.Location = new Point(252, 440);
        btnUninstall.Size = new Size(204, 36);
        btnUninstall.Click += (s2, e2) => UninstallLauncher();

        lblStatus = new Label();
        lblStatus.Text = "状态：未连接";
        lblStatus.Location = new Point(24, 488);
        lblStatus.Size = new Size(430, 24);
        lblStatus.ForeColor = Color.DimGray;

        lblCounters = new Label();
        lblCounters.Text = "摔车拦截 0 次 · 攻击强化 0 次";
        lblCounters.Location = new Point(24, 512);
        lblCounters.Size = new Size(430, 24);
        lblCounters.ForeColor = Color.SteelBlue;

        lblInfo = new Label();
        lblInfo.Text = "攻击力倍数作用于拳/鞭/棍/踢的伤害，踢击的冲量随伤害同步放大。\r\n热键：F8 召唤警察（比赛中可用）。\r\n多车手/玩家车辆：安装启动器后用 Steam/双击启动即可；修改人数或车辆后会自动保存。\r\n安装启动器会把 RoadRash95.exe 改名为 RoadRash95_orig.exe 并放入启动器，可随时一键还原。";
        lblInfo.Location = new Point(24, 546);
        lblInfo.Size = new Size(430, 96);
        lblInfo.ForeColor = Color.Gray;

        // 恢复上次保存的车手数/车辆（HKCU）
        try
        {
            int cr, cb;
            ReadCfg(out cr, out cb);
            if (cr >= 1 && cr <= 10000) { numRacers.Value = cr; _racerAi = cr; }
            int bi = Array.IndexOf(BikeIdx, cb);
            if (cb >= 0 && bi >= 0) cmbBike.SelectedIndex = bi + 1;
        }
        catch { }

        Controls.Add(chkNeverFall);
        Controls.Add(lbl);
        Controls.Add(trkAttack);
        Controls.Add(lblMult);
        Controls.Add(chkNitro);
        Controls.Add(chkNitroCd);
        Controls.Add(chkNoBust);
        Controls.Add(chkWeapon);
        Controls.Add(rdoClub);
        Controls.Add(rdoWhip);
        Controls.Add(chkCond);
        Controls.Add(lblWalk);
        Controls.Add(cmbWalk);
        Controls.Add(chkDownOut);
        Controls.Add(chkHand);
        Controls.Add(chkGale);
        Controls.Add(chkTruck);
        Controls.Add(lblRegenCap);
        Controls.Add(trkRegen);
        Controls.Add(lblRegen);
        Controls.Add(lblLaneCap);
        Controls.Add(trkLanes);
        Controls.Add(lblLanes);
        Controls.Add(lblRacerCap);
        Controls.Add(numRacers);
        Controls.Add(lblRacers);
        Controls.Add(lblBike);
        Controls.Add(cmbBike);
        Controls.Add(btnInstall);
        Controls.Add(btnUninstall);
        Controls.Add(lblStatus);
        Controls.Add(lblCounters);
        Controls.Add(lblInfo);

        timer = new Timer();
        timer.Interval = 500;
        timer.Tick += (s, e) => RefreshStatus();
        timer.Start();

        hkTimer = new Timer();
        hkTimer.Interval = 20;
        hkTimer.Tick += (s, e) =>
        {
            short k = Native.GetAsyncKeyState(0x77); // F8
            if ((k & 0x8000) != 0) { if (!_hkF8) { _hkF8 = true; SummonCop(); } } else _hkF8 = false;
            short tb = Native.GetAsyncKeyState(0x09); // Tab
            bool down = (tb & 0x8000) != 0;
            if (down) { if (!_hkTab) { _hkTab = true; if (_gale) JumpNow(); } } else _hkTab = false;
        };
        hkTimer.Start();
    }

    void Log(string msg)
    {
        SLog(msg);
    }

    static void SLog(string msg)
    {
        try
        {
            string f = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "RoadRashTrainer.log");
            File.AppendAllText(f, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + msg + Environment.NewLine);
        }
        catch { }
    }

    // 配置存 HKCU，修改器放在任何目录都能读到
    static void WriteCfg(int racers, int bike)
    {
        try
        {
            using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\RoadRashTrainer"))
            {
                k.SetValue("racers", racers, Microsoft.Win32.RegistryValueKind.DWord);
                k.SetValue("bike", bike, Microsoft.Win32.RegistryValueKind.DWord);
            }
        }
        catch { }
    }

    static void ReadCfg(out int racers, out int bike)
    {
        racers = 14; bike = -1;
        try
        {
            using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\RoadRashTrainer"))
            {
                if (k == null) return;
                object r = k.GetValue("racers");
                object b = k.GetValue("bike");
                if (r is int) racers = (int)r;
                if (b is int) bike = (int)b;
            }
        }
        catch { }
    }

    void SaveConfig()
    {
        WriteCfg((int)numRacers.Value, _playerBike);
    }

    static void WriteGamePath(string p)
    {
        try
        {
            using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\RoadRashTrainer"))
                k.SetValue("gamepath", p, Microsoft.Win32.RegistryValueKind.String);
        }
        catch { }
    }

    static string ReadGamePath()
    {
        try
        {
            using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\RoadRashTrainer"))
            {
                object v = k == null ? null : k.GetValue("gamepath");
                return v as string ?? "";
            }
        }
        catch { return ""; }
    }

    // 从 Steam 安装目录和库配置里自动找游戏目录
    static string FindSteamGameDir()
    {
        try
        {
            string steam = null;
            using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam"))
            {
                if (k != null) steam = k.GetValue("SteamPath") as string;
            }
            if (steam == null)
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Valve\Steam"))
                {
                    if (k != null) steam = k.GetValue("InstallPath") as string;
                }
            }
            if (steam == null) return "";
            steam = steam.Replace('/', '\\');
            var libs = new List<string>();
            libs.Add(steam);
            string vdf = Path.Combine(steam, "steamapps", "libraryfolders.vdf");
            if (File.Exists(vdf))
            {
                foreach (string line in File.ReadAllLines(vdf))
                {
                    Match m = Regex.Match(line, "\"path\"\\s+\"([^\"]+)\"");
                    if (m.Success) libs.Add(m.Groups[1].Value.Replace("\\\\", "\\"));
                }
            }
            foreach (string lib in libs)
            {
                string common = Path.Combine(lib, "steamapps", "common");
                if (!Directory.Exists(common)) continue;
                foreach (string d in Directory.GetDirectories(common))
                {
                    if (File.Exists(Path.Combine(d, "RoadRash95.exe")) || File.Exists(Path.Combine(d, "RoadRash95_orig.exe")))
                        return d;
                }
            }
        }
        catch { }
        return "";
    }

    string GameDir()
    {
        string d = AppDomain.CurrentDomain.BaseDirectory;
        if (File.Exists(Path.Combine(d, "RoadRash95.exe")) || File.Exists(Path.Combine(d, "RoadRash95_orig.exe")))
            return d;
        string gp = ReadGamePath();
        if (gp.Length > 0 && File.Exists(gp)) return Path.GetDirectoryName(gp);
        string steam = FindSteamGameDir();
        if (steam.Length > 0)
        {
            WriteGamePath(Path.Combine(steam, "RoadRash95.exe"));
            return steam;
        }
        return d;
    }

    void InstallLauncher(bool silent)
    {
        string dir = GameDir();
        string game = Path.Combine(dir, "RoadRash95.exe");
        string orig = Path.Combine(dir, "RoadRash95_orig.exe");
        if (!File.Exists(game) && !File.Exists(orig))
        {
            if (silent)
            {
                Log("启动器：未找到游戏目录，请点“安装 Steam 启动器”手动选择一次");
                return;
            }
            using (var fb = new FolderBrowserDialog())
            {
                fb.Description = "未自动找到游戏目录，请选择 RoadRash95.exe 所在的文件夹";
                if (fb.ShowDialog(this) != DialogResult.OK) return;
                dir = fb.SelectedPath;
                game = Path.Combine(dir, "RoadRash95.exe");
                orig = Path.Combine(dir, "RoadRash95_orig.exe");
                if (!File.Exists(game) && !File.Exists(orig))
                {
                    MessageBox.Show(this, "该目录下没有 RoadRash95.exe，请选择游戏根目录。", "提示");
                    return;
                }
                WriteGamePath(game);
            }
        }
        try
        {
            if (!File.Exists(orig))
            {
                if (!File.Exists(game)) throw new Exception("找不到 RoadRash95.exe，请确认游戏目录");
                var fi = new FileInfo(game);
                if (fi.Length != 0x1BBF80)
                    throw new Exception("RoadRash95.exe 不是原版大小（可能已被修改），请先用 Steam 校验文件恢复");
                File.Move(game, orig);
            }
            if (!string.Equals(Application.ExecutablePath, game, StringComparison.OrdinalIgnoreCase))
                File.Copy(Application.ExecutablePath, game, true);
            SaveConfig();
            WriteGamePath(orig);
            Log("启动器：安装完成 " + dir);
            if (!silent)
                MessageBox.Show(this, "安装完成。\n\n现在可以用 Steam 或双击 RoadRash95.exe 启动，多车手/换车会按当前设置生效。\n\n提示：Steam“验证文件完整性”之前请先点“卸载并还原游戏目录”。", "成功");
        }
        catch (Exception ex)
        {
            Log("启动器：安装失败 " + ex.Message);
            if (!silent) MessageBox.Show(this, "安装失败：\n" + ex.Message, "提示");
        }
    }

    // 修改设置后自动确保启动器已安装（静默）
    void AutoApplyLauncher()
    {
        string dir = GameDir();
        string game = Path.Combine(dir, "RoadRash95.exe");
        string orig = Path.Combine(dir, "RoadRash95_orig.exe");
        if (!File.Exists(orig) && !File.Exists(game))
        {
            Log("设置已保存（未找到游戏目录，安装启动器时可手动选择）");
            return;
        }
        if (!File.Exists(orig))
        {
            InstallLauncher(true);
            return;
        }
        Log("设置已保存，下次启动生效");
    }

    void UninstallLauncher()
    {
        string dir = GameDir();
        string game = Path.Combine(dir, "RoadRash95.exe");
        string orig = Path.Combine(dir, "RoadRash95_orig.exe");
        string run = Path.Combine(dir, "RoadRash95_run.exe");
        try
        {
            if (!File.Exists(orig))
            {
                MessageBox.Show(this, "没有找到 RoadRash95_orig.exe，可能未安装过启动器。", "提示");
                return;
            }
            if (File.Exists(game))
            {
                var fi = new FileInfo(game);
                if (fi.Length != 0x1BBF80) File.Delete(game);
            }
            File.Move(orig, game);
            try { File.Delete(run); } catch { }
            Log("启动器：已卸载并还原 " + game);
            MessageBox.Show(this, "已还原为原版 RoadRash95.exe。", "成功");
        }
        catch (Exception ex)
        {
            Log("启动器：卸载失败 " + ex.Message);
            MessageBox.Show(this, "卸载失败：\n" + ex.Message, "提示");
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!string.IsNullOrEmpty(_modExePath))
        {
            try { File.Delete(_modExePath); } catch { }
            _modExePath = null;
        }
        base.OnFormClosing(e);
    }

    void LaunchGame()
    {
        _racerAi = (int)numRacers.Value;
        if (_racerAi < 1) _racerAi = 1;
        if (_racerAi > 10000) _racerAi = 10000;
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        string exe = Path.Combine(dir, "RoadRash95.exe");
        if (!File.Exists(exe))
        {
            string gp = ReadGamePath();
            if (gp.Length > 0 && File.Exists(gp))
            {
                exe = gp;
                dir = Path.GetDirectoryName(gp);
            }
        }
        if (!File.Exists(exe))
        {
            string steam = FindSteamGameDir();
            if (steam.Length > 0)
            {
                dir = steam;
                exe = Path.Combine(steam, "RoadRash95.exe");
                if (!File.Exists(exe)) exe = Path.Combine(steam, "RoadRash95_orig.exe");
            }
        }
        if (!File.Exists(exe))
        {
            MessageBox.Show(this, "当前目录下没有找到 RoadRash95.exe。\n请把本修改器放到游戏根目录，或从 Steam 启动游戏后点“附加”。", "提示");
            return;
        }
        // 安装了启动器时，真正的原版是 RoadRash95_orig.exe
        string origExe = Path.Combine(dir, "RoadRash95_orig.exe");
        if (File.Exists(origExe)) exe = origExe;
        WriteGamePath(exe);
        _racerBaked = false;
        _modExePath = null;
        uint pid;
        if (_racerAi > 14)
        {
            // 多车手：生成补丁副本（原文件不动），再用普通方式启动
            try
            {
                byte[] orig = File.ReadAllBytes(exe);
                if (orig.Length != 0x1BBF80 || orig[0x12E] != 0x08)
                {
                    MessageBox.Show(this, orig.Length > 0x1BBF80
                        ? "检测到 RoadRash95.exe 已被其他修改器打过补丁。\n请先恢复原版（Steam 校验文件）后再使用多车手功能。"
                        : "游戏版本不匹配：RoadRash95.exe 应为原版 1818496 字节。", "提示");
                    return;
                }
                byte[] patched = BuildPatchedExe(orig, _racerAi, _playerBike);
                string mod = Path.Combine(dir, "RoadRash95_run.exe");
                try { File.Delete(mod); } catch { }
                File.WriteAllBytes(mod, patched);
                exe = mod;
                _modExePath = mod;
                _racerBaked = true;
                Log("多车手：已生成补丁副本 RoadRash95_run.exe（" + _racerAi + " 人）");
            }
            catch (Exception ex)
            {
                Log("多车手：生成补丁副本失败 " + ex.Message);
                MessageBox.Show(this, "生成多车手副本失败（可能上次的副本仍被占用，请先退出游戏）：\n" + ex.Message, "提示");
                return;
            }
        }
        {
            Native.STARTUPINFO si = new Native.STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(Native.STARTUPINFO));
            Native.PROCESS_INFORMATION pi;
            if (!Native.CreateProcessW(exe, null, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, dir,
                ref si, out pi))
            {
                Log("启动游戏失败 错误码=" + Marshal.GetLastWin32Error());
                MessageBox.Show(this, "启动游戏失败（错误码 " + Marshal.GetLastWin32Error() + "）", "提示");
                return;
            }
            pid = (uint)pi.dwProcessId;
            Native.CloseHandle(pi.hThread);
            Native.CloseHandle(pi.hProcess);
        }
        Log("已启动游戏 PID=" + pid + "，等待主窗口…");
        bool baked = _racerBaked;
        for (int i = 0; i < 60; i++)
        {
            System.Threading.Thread.Sleep(500);
            try
            {
                Process p = Process.GetProcessById((int)pid);
                p.Refresh();
                if (p.MainWindowHandle != IntPtr.Zero) { System.Threading.Thread.Sleep(1200); break; }
            }
            catch { break; }
        }
        string err = "";
        bool ok = false;
        for (int attempt = 0; attempt < 3 && !ok; attempt++)
        {
            _racerBaked = baked;
            _suspendedLaunch = false;
            ok = DoAttach(pid, out err);
            _racerBaked = false;
            if (!ok) System.Threading.Thread.Sleep(800);
        }
        if (ok)
        {
            if (baked) { _racerInjected = true; _racerInjectedV = _racerAi; }
            _bikeSlotAddr = 0;
            _bikeLogged = false;
            WritePlayerBike();
            Log("附加成功 PID=" + pid + " base=0x" + _base.ToString("X") + " cave=0x" + _cave.ToString("X"));
            StartDiag();
            MessageBox.Show(this, "已启动并附加成功。\n进入比赛后即可生效。", "成功");
        }
        else
        {
            Log("自动附加失败：" + err + "（可等进入菜单后手动点“附加到已运行的游戏”）");
            MessageBox.Show(this, "游戏已启动，但自动附加失败：" + err + "\n请等进入菜单后点“附加到已运行的游戏”。", "提示");
        }
    }

    // 调试器方式启动：在加载器重定位前注入多车手补丁，然后放行并脱离
    static bool LaunchDebugAndInject(string exe, string dir, int v, int bikeIdx, out uint pid, out string error)
    {
        pid = 0; error = "";
        Native.STARTUPINFO si = new Native.STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(Native.STARTUPINFO));
        Native.PROCESS_INFORMATION pi;
        if (!Native.CreateProcessW(exe, null, IntPtr.Zero, IntPtr.Zero, false, 0x00000002, IntPtr.Zero, dir,
            ref si, out pi))
        {
            error = "CreateProcess 失败，错误码 " + Marshal.GetLastWin32Error();
            return false;
        }
        pid = (uint)pi.dwProcessId;
        Native.CloseHandle(pi.hThread);
        byte[] ev = new byte[512];
        uint did = 0, tid = 0;
        bool got = false;
        for (int i = 0; i < 40; i++)
        {
            if (!Native.WaitForDebugEvent(ev, 5000)) { error = "等待调试事件失败，错误码 " + Marshal.GetLastWin32Error(); break; }
            uint code = BitConverter.ToUInt32(ev, 0);
            did = BitConverter.ToUInt32(ev, 4);
            tid = BitConverter.ToUInt32(ev, 8);
            if (code == 3) { got = true; break; }          // CREATE_PROCESS_DEBUG_EVENT
            Native.ContinueDebugEvent(did, tid, 0x00010002);
        }
        if (!got)
        {
            if (error == "") error = "未收到 CREATE_PROCESS 调试事件";
            Native.DebugActiveProcessStop(pid);
            Native.CloseHandle(pi.hProcess);
            return false;
        }
        string perr;
        uint baseAddr = ModuleBaseByPeb(pi.hProcess, out perr);
        if (baseAddr == 0)
        {
            error = "读取模块基址失败：" + perr;
            Native.ContinueDebugEvent(did, tid, 0x00010002);
            Native.DebugActiveProcessStop(pid);
            Native.CloseHandle(pi.hProcess);
            return false;
        }
        bool ok = ApplyRacerInMemory(pi.hProcess, baseAddr, v, bikeIdx, out error);
        Native.ContinueDebugEvent(did, tid, 0x00010002);
        Native.DebugActiveProcessStop(pid);
        Native.CloseHandle(pi.hProcess);
        return ok;
    }

    static void MemWrite(IntPtr h, uint addr, byte[] data)
    {
        IntPtr ow;
        Native.WriteProcessMemory(h, (IntPtr)addr, data, data.Length, out ow);
    }

    static uint MemRead32(IntPtr h, uint addr)
    {
        byte[] b = new byte[4]; IntPtr rd;
        if (!Native.ReadProcessMemory(h, (IntPtr)addr, b, 4, out rd)) return 0xFFFFFFFF;
        return BitConverter.ToUInt32(b, 0);
    }

    static void MemPatch32(IntPtr h, uint addr, uint val)
    {
        MemWrite(h, addr, BitConverter.GetBytes(val));
    }

    // 把参考修改器的全部多车手补丁直接写进内存（不修改文件）
    static bool ApplyRacerInMemory(IntPtr h, uint baseAddr, int v, int bikeIdx, out string error)
    {
        error = "";
        uint delta = baseAddr - 0x400000;
        uint probe = MemRead32(h, baseAddr + 0x14B25);
        bool preReloc = (probe == 0x61AF40);

        IntPtr r = Native.VirtualAllocEx(h, (IntPtr)(baseAddr + 0x240000), (IntPtr)0x603000,
            Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (r == IntPtr.Zero)
            r = Native.VirtualAllocEx(h, IntPtr.Zero, (IntPtr)0x603000,
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (r == IntPtr.Zero) { error = "分配注入区域失败"; return false; }
        uint codeVa = (uint)r, dataVa = codeVa + 0x1000;
        int shift = (int)(codeVa - 0x634000);

        // 代码块 + 数据段
        byte[] blob = (byte[])RacerPatchData.Rrmod.Clone();
        SetDword(blob, 0x15E, v + 1);
        SetDword(blob, 0x194, v - 2);
        SetDword(blob, 0x1C1, v - 2);
        SetDword(blob, 0x20A, v - 1);
        SetDword(blob, 0x421, v + 1);
        SetDword(blob, 0x496, v);
        SetDword(blob, 0x4A7, v);
        SetDword(blob, 0x532, v);
        if (bikeIdx >= 0)
        {
            blob[0x73B] = (byte)bikeIdx;
            SetDword(blob, 0x784, bikeIdx);
            SetDword(blob, 0x796, bikeIdx);
        }
        AddDword(blob, RacerPatchData.ImageRefOff, -shift + (int)delta);
        AddDword(blob, RacerPatchData.ExitRelOff, (int)delta - shift);
        MemWrite(h, codeVa, blob);
        for (int i = 0; i < RacerPatchData.RrOff.Length; i++)
            MemPatch32(h, dataVa + (uint)RacerPatchData.RrOff[i], (uint)RacerPatchData.RrVal[i]);

        // 映射参考布局里的地址到本次注入的实际位置
        Func<uint, uint> map = (iv) =>
        {
            if (iv >= 0x635000 && iv < 0x635000 + 0x602000) return dataVa + (iv - 0x635000);
            if (iv >= 0x634000 && iv < 0x634800) return codeVa + (iv - 0x634000);
            return baseAddr + (iv - 0x400000);
        };
        Func<uint, uint> reloc = (rt) => preReloc ? (rt - delta) : rt;

        // .text 可写（补丁点都在 RVA 0x1000..0x5F000 内）
        uint op;
        Native.VirtualProtectEx(h, (IntPtr)(baseAddr + 0x1000), (IntPtr)0x5E000, Native.PAGE_EXECUTE_READWRITE, out op);

        // 文件版会把下面 14 个重定位项改成忽略，避免加载器改写补丁字节。
        // 内存注入时加载器已经重定位过，这里先把它们减回去，保持与文件版一致。
        if (!preReloc && delta != 0)
        {
            uint[] relTargets = new uint[] {
                0x414B3A, 0x415512, 0x43838F, 0x438529, 0x439F17, 0x439FB1,
                0x43AFAE, 0x442E6B, 0x442E8D, 0x44A55F, 0x44A569, 0x44A56E,
                0x458F37, 0x45D8CF
            };
            for (int i = 0; i < relTargets.Length; i++)
            {
                uint a = baseAddr + (relTargets[i] - 0x400000);
                uint cur = MemRead32(h, a);
                if (cur != 0xFFFFFFFF) MemPatch32(h, a, cur - delta);
            }
        }

        for (int i = 0; i < RacerPatchData.AbsVa.Length; i++)
        {
            if (RacerPatchData.AbsOld[i] == 0x6041A4 && RacerPatchData.AbsNew[i] == 0x63473B && bikeIdx < 0) continue;
            MemPatch32(h, baseAddr + (RacerPatchData.AbsVa[i] - 0x400000), reloc(map(RacerPatchData.AbsNew[i])));
        }
        for (int i = 0; i < RacerPatchData.DynAbsVa.Length; i++)
        {
            uint va = RacerPatchData.DynAbsVa[i];
            uint nv;
            if (va == 0x414A95 || va == 0x414BF6) nv = 0x635000 + 4u * (uint)(v + 1);
            else if (va == 0x416B09 || va == 0x416BB8 || va == 0x416C6B || va == 0x4170B3) nv = 0x635000 + 4u * (uint)v;
            else if (va == 0x443F1B || va == 0x444078 || va == 0x444296 || va == 0x4445D1 || va == 0x4450C6 || va == 0x44A247) nv = 0x63EC44 + 4u * (uint)(v + 1);
            else nv = 0x63EC44 + 4u * (uint)v;
            MemPatch32(h, baseAddr + (va - 0x400000), reloc(map(nv)));
        }
        for (int i = 0; i < RacerPatchData.RostBaseVa.Length; i++)
            MemPatch32(h, baseAddr + (RacerPatchData.RostBaseVa[i] - 0x400000), reloc(map(RacerPatchData.RostBaseNew[i])));
        for (int i = 0; i < RacerPatchData.RawVa.Length; i++)
        {
            uint va = RacerPatchData.RawVa[i];
            if (bikeIdx < 0 && (va == 0x414DFD || va == 0x414E02 || va == 0x414E41 || va == 0x414E46)) continue;
            byte[] bs = ParseHex(RacerPatchData.RawHex[i]);
            MemWrite(h, baseAddr + (va - 0x400000), bs);
        }
        // 代码块入口的 rel32 需要随代码块位置修正
        for (int i = 0; i < RacerPatchData.RawRelVa.Length; i++)
        {
            uint rva = RacerPatchData.RawRelVa[i];
            // 不选车时 0x414DFD/0x414E41 的调用补丁被跳过，其操作数也不能改
            if (bikeIdx < 0 && (rva == 0x414DFE || rva == 0x414E42)) continue;
            MemPatch32(h, baseAddr + (rva - 0x400000),
                (uint)(RacerPatchData.RawRelVal[i] + shift - (int)delta));
        }
        MemPatch32(h, baseAddr + 0x1547F, (uint)(v + 1));
        MemPatch32(h, baseAddr + 0x4A429, (uint)v);
        Native.VirtualProtectEx(h, (IntPtr)(baseAddr + 0x1000), (IntPtr)0x5E000, op, out op);

        SLog("多车手：内存注入完成，总车手数 " + v + "（" + (preReloc ? "重定位前" : "重定位后") + "），块 0x" + codeVa.ToString("X"));
        return true;
    }

    static void AddDword(byte[] d, int[] offs, int val)
    {
        for (int i = 0; i < offs.Length; i++)
        {
            int o = offs[i];
            int old = BitConverter.ToInt32(d, o);
            BitConverter.GetBytes(old + val).CopyTo(d, o);
        }
    }

    bool AttachGame(bool interactive)
    {
        if (_attached && _pid != 0 && ProcessAlive(_pid))
        {
            PushConfig();
            RefreshStatus();
            if (interactive) MessageBox.Show(this, "已经附加到游戏进程。", "提示");
            return true;
        }

        Process[] ps = FindGameProcesses();
        if (ps.Length == 0)
        {
            if (interactive)
                MessageBox.Show(this, "没有找到正在运行的 RoadRash95.exe。\n请先启动游戏，或在 Steam 中打开游戏。", "提示");
            return false;
        }

        foreach (Process p in ps)
        {
            _triedPid = (uint)p.Id;
            string err;
            _suspendedLaunch = false;
            if (DoAttach((uint)p.Id, out err))
            {
                _lastErr = "";
                Log("附加成功 PID=" + p.Id + " base=0x" + _base.ToString("X") + " cave=0x" + _cave.ToString("X"));
                StartDiag();
                if (interactive)
                    MessageBox.Show(this, "附加成功，补丁已安装。\n进入比赛后即可生效。", "成功");
                return true;
            }
            _lastErr = err;
            Log("附加失败 PID=" + p.Id + " 原因=" + err);
            if (interactive)
                MessageBox.Show(this, err, "附加失败");
        }
        return false;
    }

    static bool ProcessAlive(uint pid)
    {
        try { return !Process.GetProcessById((int)pid).HasExited; }
        catch { return false; }
    }

    static uint ModuleBase(uint pid, string name, out string error)
    {
        error = "";
        IntPtr snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, pid);
        if (snap == new IntPtr(-1))
        {
            error = "模块快照失败（错误码 " + Marshal.GetLastWin32Error() + "）";
            return 0;
        }
        try
        {
            Native.MODULEENTRY32 me = new Native.MODULEENTRY32();
            me.dwSize = (uint)Marshal.SizeOf(typeof(Native.MODULEENTRY32));
            if (Native.Module32First(snap, ref me))
            {
                do
                {
                    if (string.Equals(me.szModule, name, StringComparison.OrdinalIgnoreCase))
                        return (uint)me.modBaseAddr.ToInt64();
                } while (Native.Module32Next(snap, ref me));
            }
            error = "未在进程模块中找到 " + name + "（错误码 " + Marshal.GetLastWin32Error() + "）";
        }
        finally { Native.CloseHandle(snap); }
        return 0;
    }

    // 挂起启动时 Toolhelp 快照不可用，从 PEB 读取 ImageBaseAddress
    static uint ModuleBaseByPeb(IntPtr h, out string error)
    {
        error = "";
        IntPtr peb = IntPtr.Zero;
        int ret;
        int st = Native.NtQueryInformationProcess(h, 26, out peb, IntPtr.Size, out ret);
        if (st != 0 || peb == IntPtr.Zero)
        {
            Native.PROCESS_BASIC_INFORMATION pbi = new Native.PROCESS_BASIC_INFORMATION();
            st = Native.NtQueryInformationProcessPbi(h, 0, ref pbi,
                Marshal.SizeOf(typeof(Native.PROCESS_BASIC_INFORMATION)), out ret);
            if (st == 0) peb = pbi.PebBaseAddress;
        }
        if (peb == IntPtr.Zero)
        {
            error = "无法读取 PEB（NTSTATUS=0x" + st.ToString("X") + "）";
            return 0;
        }
        byte[] buf = ReadBytes(h, (uint)peb.ToInt64() + 8, 4);
        if (buf == null) { error = "读取 PEB.ImageBaseAddress 失败"; return 0; }
        return BitConverter.ToUInt32(buf, 0);
    }

    bool DoAttach(uint pid, out string err)
    {
        err = "";
        IntPtr h = Native.OpenProcess(
            Native.PROCESS_VM_OPERATION | Native.PROCESS_VM_READ |
            Native.PROCESS_VM_WRITE | Native.PROCESS_QUERY_INFORMATION, false, pid);
        if (h == IntPtr.Zero)
        {
            err = "打开游戏进程失败（错误码 " + Marshal.GetLastWin32Error() + "），请以管理员身份运行。";
            return false;
        }

        string modErr;
        uint b = ModuleBase(pid, "RoadRash95.exe", out modErr);
        if (b == 0)
        {
            string pebErr;
            b = ModuleBaseByPeb(h, out pebErr);
            if (b == 0)
            {
                Native.CloseHandle(h);
                err = modErr + "；" + pebErr;
                return false;
            }
            Log("模块基址改用 PEB 读取：0x" + b.ToString("X"));
        }

        // 上一版装过“警察拦截”钩子的话，先还原原始字节，避免留下悬空跳转
        byte[] oldBust = ReadBytes(h, b + OFF_OLD_BUST, OldBustOrig.Length);
        if (oldBust != null && oldBust[0] == 0xE9)
        {
            uint op;
            Native.VirtualProtectEx(h, (IntPtr)(b + OFF_OLD_BUST), (IntPtr)OldBustOrig.Length, Native.PAGE_EXECUTE_READWRITE, out op);
            IntPtr ow;
            Native.WriteProcessMemory(h, (IntPtr)(b + OFF_OLD_BUST), OldBustOrig, OldBustOrig.Length, out ow);
            Native.VirtualProtectEx(h, (IntPtr)(b + OFF_OLD_BUST), (IntPtr)OldBustOrig.Length, op, out op);
            Log("已还原旧版警察拦截补丁");
        }

        // 上一版装过“位置推进拦截”钩子的话，先还原原始字节
        byte[] oldPosHook = ReadBytes(h, b + 0x15D61, 6);
        if (oldPosHook != null && oldPosHook[0] == 0xE9)
        {
            uint op;
            IntPtr ow;
            Native.VirtualProtectEx(h, (IntPtr)(b + 0x15D61), (IntPtr)6, Native.PAGE_EXECUTE_READWRITE, out op);
            Native.WriteProcessMemory(h, (IntPtr)(b + 0x15D61),
                new byte[] { 0x01, 0x7E, 0x1C, 0x8B, 0x46, 0x1C }, 6, out ow);
            Native.VirtualProtectEx(h, (IntPtr)(b + 0x15D61), (IntPtr)6, op, out op);
            Log("已还原旧版位置拦截补丁");
        }

        // 逐个补丁点判断：是原始字节，还是我们之前装过的跳转
        bool anyPatched = false;
        for (int i = 0; i < Sites.Length; i++)
        {
            byte[] cur = ReadBytes(h, b + Sites[i].Rva, Sites[i].Expect.Length);
            if (cur == null)
            {
                Native.CloseHandle(h);
                err = "读取游戏代码失败。";
                return false;
            }
            if (cur[0] == 0xE9) { anyPatched = true; continue; }
            if (!BytesEqual(cur, Sites[i].Expect, Sites[i].StableLen))
            {
                Native.CloseHandle(h);
                err = "游戏代码与预期不一致（模块基址 0x" + b.ToString("X") + "）。\n可能是游戏版本不同，或已被其他修改器改过。";
                return false;
            }
        }
        if (anyPatched)
        {
            // 还原旧版补丁（只还原那些确实是跳转的），再安装当前版本
            for (int i = 0; i < Sites.Length; i++)
            {
                byte[] c0 = ReadBytes(h, b + Sites[i].Rva, 1);
                if (c0 == null || c0[0] != 0xE9) continue;
                uint oldProt;
                Native.VirtualProtectEx(h, (IntPtr)(b + Sites[i].Rva), (IntPtr)Sites[i].Expect.Length, Native.PAGE_EXECUTE_READWRITE, out oldProt);
                IntPtr wr;
                byte[] orig = (byte[])Sites[i].Expect.Clone();
                if (Sites[i].AbsRva != 0)
                    BitConverter.GetBytes(b + Sites[i].AbsRva).CopyTo(orig, orig.Length - 4);
                Native.WriteProcessMemory(h, (IntPtr)(b + Sites[i].Rva), orig, orig.Length, out wr);
                Native.VirtualProtectEx(h, (IntPtr)(b + Sites[i].Rva), (IntPtr)Sites[i].Expect.Length, oldProt, out oldProt);
            }
            Log("已还原旧补丁，准备安装新版本");
        }

        int size = CAVE_SIZE;
        IntPtr cave = Native.VirtualAllocEx(h, IntPtr.Zero, (IntPtr)size,
            Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (cave == IntPtr.Zero) { Native.CloseHandle(h); err = "分配内存失败。"; return false; }
        uint caveAddr = (uint)cave.ToInt64();
        // 超级拳淘汰表：按对象指针哈希，避免多车手编号超过 255 后相互覆盖
        IntPtr et = Native.VirtualAllocEx(h, IntPtr.Zero, (IntPtr)(ELIM_HASH_SIZE * 4),
            Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_READWRITE);
        if (et == IntPtr.Zero)
        {
            Native.VirtualFreeEx(h, cave, IntPtr.Zero, Native.MEM_RELEASE);
            Native.CloseHandle(h);
            err = "分配淘汰表失败。";
            return false;
        }
        uint elimTableAddr = (uint)et.ToInt64();

        Dictionary<uint, uint> map = new Dictionary<uint, uint>();
        map[P_NF] = caveAddr + DATA_NF;
        map[P_MULT] = caveAddr + DATA_MULT;
        map[P_RET1] = b + OFF_CRASH1 + 6;
        map[P_RET2] = b + OFF_CRASH2 + 5;
        map[P_RET3] = b + OFF_CRASH3 + 10;
        map[P_RET4] = b + 0x12E07;
        map[P_RET5] = b + 0x132F7;
        map[P_SKIPC] = b + 0x1412E;
        map[P_CNT_C] = caveAddr + DATA_CNT_C;
        map[P_CNT_A] = caveAddr + DATA_CNT_A;
        map[P_TABLE] = b + 0x190930;
        map[P_RETDMG] = b + 0x18FAF;
        map[P_P1] = caveAddr + DATA_P1;
        map[P_O1] = caveAddr + DATA_O1;
        map[P_P2] = caveAddr + DATA_P2;
        map[P_O2] = caveAddr + DATA_O2;
        map[P_P3] = caveAddr + DATA_P3;
        map[P_O3] = caveAddr + DATA_O3;
        map[P_P4] = caveAddr + DATA_P4;
        map[P_O4] = caveAddr + DATA_O4;
        map[P_CACHE] = caveAddr + DATA_CACHE;

        byte[] blob = (byte[])CaveBlob.Clone();
        foreach (KeyValuePair<uint, uint> kv in map)
        {
            byte[] pat = BitConverter.GetBytes(kv.Key);
            byte[] rep = BitConverter.GetBytes(kv.Value);
            for (int i = 0; i + 4 <= blob.Length; i++)
            {
                if (blob[i] == pat[0] && blob[i + 1] == pat[1] && blob[i + 2] == pat[2] && blob[i + 3] == pat[3])
                {
                    rep.CopyTo(blob, i);
                    i += 3;
                }
            }
        }
        byte[] full = new byte[size];
        Array.Copy(blob, full, blob.Length);
        // 新版伤害钩子：额外把“玩家命中的目标 biker”记到 DATA_TGT
        {
            BitConverter.GetBytes(b + 0x18FAF).CopyTo(full, DATA_RETDMG2);
            var dmg = new System.Collections.Generic.List<byte>();
            dmg.AddRange(new byte[] { 0x0F, 0xAF, 0x04, 0xB5 });
            dmg.AddRange(BitConverter.GetBytes(b + 0x190930));      // imul eax,[esi*4+0x590930]
            dmg.AddRange(new byte[] { 0x8B, 0x0D });
            dmg.AddRange(BitConverter.GetBytes(caveAddr + DATA_CACHE)); // mov ecx,[cache]
            dmg.AddRange(new byte[] { 0x85, 0xC9 });                // test ecx,ecx
            dmg.AddRange(new byte[] { 0x74, 0x28 });                // je skip
            dmg.AddRange(new byte[] { 0x39, 0xCF });                // cmp edi,ecx
            dmg.AddRange(new byte[] { 0x75, 0x24 });                // jne skip
            dmg.AddRange(new byte[] { 0x89, 0x1D });
            dmg.AddRange(BitConverter.GetBytes(caveAddr + DATA_TGT)); // mov [tgt],ebx
            dmg.AddRange(new byte[] { 0x8B, 0x0D });
            dmg.AddRange(BitConverter.GetBytes(caveAddr + DATA_MULT)); // mov ecx,[mult]
            dmg.AddRange(new byte[] { 0x83, 0xF9, 0x01 });          // cmp ecx,1
            dmg.AddRange(new byte[] { 0x7E, 0x13 });                // jle skip
            dmg.AddRange(new byte[] { 0x83, 0xF9, 0x0A });          // cmp ecx,10
            dmg.AddRange(new byte[] { 0x7E, 0x05 });                // jle ok
            dmg.AddRange(new byte[] { 0xB9, 0x0A, 0x00, 0x00, 0x00 }); // mov ecx,10
            dmg.AddRange(new byte[] { 0x0F, 0xAF, 0xC1 });          // imul eax,ecx
            dmg.AddRange(new byte[] { 0xFF, 0x05 });
            dmg.AddRange(BitConverter.GetBytes(caveAddr + DATA_CNT_A)); // inc [cntA]
            dmg.AddRange(new byte[] { 0xFF, 0x25 });
            dmg.AddRange(BitConverter.GetBytes(caveAddr + DATA_RETDMG2)); // jmp [ret]
            dmg.ToArray().CopyTo(full, CAVE_DMG2);
        }
        // 超级手：攻击者是自己时，把纵向命中距离 0x40 放宽到 0x400
        {
            var hand = new System.Collections.Generic.List<byte>();
            hand.AddRange(new byte[] { 0xA1 });                       // mov eax,[玩家全局]
            hand.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            hand.AddRange(new byte[] { 0x39, 0xD8 });                 // cmp eax,ebx
            hand.AddRange(new byte[] { 0x75, 0x1F });                 // jne normal(40)
            hand.AddRange(new byte[] { 0xA1 });                       // mov eax,[开关]
            hand.AddRange(BitConverter.GetBytes(caveAddr + DATA_HAND));
            hand.AddRange(new byte[] { 0x85, 0xC0 });                 // test eax,eax
            hand.AddRange(new byte[] { 0x74, 0x16 });                 // je normal(40)
            hand.AddRange(new byte[] { 0x81, 0xF9, 0x00, 0x04, 0x00, 0x00 }); // cmp ecx,0x400
            hand.AddRange(new byte[] { 0x7D, 0x18 });                 // jge fail(50)
            hand.AddRange(new byte[] { 0xE9 });
            hand.AddRange(BitConverter.GetBytes((b + 0x193A3) - (caveAddr + CAVE_HAND + 31)));
            while (hand.Count < 40) hand.Add(0x90);
            hand.AddRange(new byte[] { 0x83, 0xF9, 0x40 });           // cmp ecx,0x40
            hand.AddRange(new byte[] { 0x7D, 0x05 });                 // jge fail(50)
            hand.AddRange(new byte[] { 0xE9 });
            hand.AddRange(BitConverter.GetBytes((b + 0x193A3) - (caveAddr + CAVE_HAND + 50)));
            hand.AddRange(new byte[] { 0xE9 });                       // jmp 原失败路径
            hand.AddRange(BitConverter.GetBytes((b + 0x193EB) - (caveAddr + CAVE_HAND + 55)));
            hand.ToArray().CopyTo(full, CAVE_HAND);
        }
        // 超级手：攻击者是自己时，忽略“目标必须在自己出手方向那一侧”的限制
        {
            var side = new System.Collections.Generic.List<byte>();
            side.AddRange(new byte[] { 0x75, 0x0D });                 // jne 方向不符(15)
            side.AddRange(new byte[] { 0x8B, 0x43, 0x1C });           // mov eax,[ebx+0x1c]
            side.AddRange(new byte[] { 0xE9 });
            side.AddRange(BitConverter.GetBytes((b + 0x19390) - (caveAddr + CAVE_SIDE + 10)));
            while (side.Count < 15) side.Add(0x90);
            side.AddRange(new byte[] { 0x8B, 0x15 });                 // mov edx,[玩家全局]
            side.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            side.AddRange(new byte[] { 0x39, 0xDA });                 // cmp edx,ebx
            side.AddRange(new byte[] { 0x75, 0x15 });                 // jne fail(46)
            side.AddRange(new byte[] { 0x8B, 0x15 });                 // mov edx,[开关]
            side.AddRange(BitConverter.GetBytes(caveAddr + DATA_HAND));
            side.AddRange(new byte[] { 0x85, 0xD2 });                 // test edx,edx
            side.AddRange(new byte[] { 0x74, 0x0B });                 // je fail(46)
            side.AddRange(new byte[] { 0x8B, 0x43, 0x1C });           // mov eax,[ebx+0x1c]
            side.AddRange(new byte[] { 0xE9 });
            side.AddRange(BitConverter.GetBytes((b + 0x19390) - (caveAddr + CAVE_SIDE + 43)));
            while (side.Count < 46) side.Add(0x90);
            side.AddRange(new byte[] { 0xE9 });                       // jmp 原失败路径
            side.AddRange(BitConverter.GetBytes((b + 0x193EB) - (caveAddr + CAVE_SIDE + 51)));
            side.ToArray().CopyTo(full, CAVE_SIDE);
        }
        // 超级手：攻击者是自己时，横向命中距离放大 8 倍
        {
            var lat = new System.Collections.Generic.List<byte>();
            lat.AddRange(new byte[] { 0x8B, 0x15 });                  // mov edx,[玩家全局]
            lat.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            lat.AddRange(new byte[] { 0x39, 0xDA });                  // cmp edx,ebx
            lat.AddRange(new byte[] { 0x75, 0x12 });                  // jne normal(28)
            lat.AddRange(new byte[] { 0x8B, 0x15 });                  // mov edx,[开关]
            lat.AddRange(BitConverter.GetBytes(caveAddr + DATA_HAND));
            lat.AddRange(new byte[] { 0x85, 0xD2 });                  // test edx,edx
            lat.AddRange(new byte[] { 0x74, 0x08 });                  // je normal(28)
            lat.AddRange(new byte[] { 0xC1, 0xE1, 0x0F });            // shl ecx,0xf（= 8 倍）
            lat.AddRange(new byte[] { 0xEB, 0x06 });                  // jmp cmp(31)
            while (lat.Count < 28) lat.Add(0x90);
            lat.AddRange(new byte[] { 0xC1, 0xE1, 0x0C });            // shl ecx,0xc
            lat.AddRange(new byte[] { 0x3B, 0xC1 });                  // cmp eax,ecx
            lat.AddRange(new byte[] { 0xE9 });
            lat.AddRange(BitConverter.GetBytes((b + 0x193CF) - (caveAddr + CAVE_LAT + 38)));
            lat.ToArray().CopyTo(full, CAVE_LAT);
        }
        // 疾风步：撞击冲量造成的减速只对 AI 生效，玩家保持原速度，并标记刚发生撞击
        {
            var g1 = new System.Collections.Generic.List<byte>();
            g1.AddRange(new byte[] { 0x8B, 0x0D });                   // mov ecx,[玩家全局]
            g1.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            g1.AddRange(new byte[] { 0x3B, 0xF9 });                   // cmp ecx,edi
            g1.AddRange(new byte[] { 0x75, 0x0A });                   // jne orig(20)
            g1.AddRange(new byte[] { 0x8B, 0x0D });                   // mov ecx,[开关]
            g1.AddRange(BitConverter.GetBytes(caveAddr + DATA_GALE));
            g1.AddRange(new byte[] { 0x85, 0xC9 });                   // test ecx,ecx
            g1.AddRange(new byte[] { 0x75, 0x0D });                   // jne skip(33)
            g1.AddRange(new byte[] { 0x29, 0x87, 0xEC, 0x00, 0x00, 0x00 }); // sub [edi+0xec],eax
            g1.AddRange(new byte[] { 0xE9 });
            g1.AddRange(BitConverter.GetBytes((b + 0x13265) - (caveAddr + CAVE_GALE1 + 31)));
            while (g1.Count < 33) g1.Add(0x90);
            g1.AddRange(new byte[] { 0x83, 0x3D });                   // cmp dword [锁定帧数],0
            g1.AddRange(BitConverter.GetBytes(caveAddr + DATA_GLOCK));
            g1.AddRange(new byte[] { 0x00 });
            g1.AddRange(new byte[] { 0x7F, 0x08 });                   // jg have(50)
            g1.AddRange(new byte[] { 0x8B, 0x47, 0x28 });             // mov eax,[edi+0x28]
            g1.AddRange(new byte[] { 0xA3 });                         // mov [锁定位置],eax
            g1.AddRange(BitConverter.GetBytes(caveAddr + DATA_GLAT));
            g1.AddRange(new byte[] { 0xC7, 0x05 });                   // mov dword [锁定帧数],24
            g1.AddRange(BitConverter.GetBytes(caveAddr + DATA_GLOCK));
            g1.AddRange(new byte[] { 0x18, 0x00, 0x00, 0x00 });
            g1.AddRange(new byte[] { 0xE9 });                         // 跳过清零，直接继续
            g1.AddRange(BitConverter.GetBytes((b + 0x13307) - (caveAddr + CAVE_GALE1 + 65)));
            g1.ToArray().CopyTo(full, CAVE_GALE1);
        }
        // 大运/疾风步：车辆碰撞回调里记录撞击，并只对玩家跳过 0.75 倍减速
        {
            var g2 = new System.Collections.Generic.List<byte>();
            g2.AddRange(new byte[] { 0x8B, 0x87, 0xC4, 0x01, 0x00, 0x00 }); // mov eax,[edi+0x1c4]
            g2.AddRange(new byte[] { 0x3B, 0x05 });                   // cmp eax,[玩家全局]
            g2.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            g2.AddRange(new byte[] { 0x75, 0x19 });                   // jne orig(39)
            g2.AddRange(new byte[] { 0x89, 0x3D });                   // mov [玩家车辆],edi
            g2.AddRange(BitConverter.GetBytes(caveAddr + DATA_BIKE));
            g2.AddRange(new byte[] { 0xC7, 0x05 });                   // mov dword [撞击标记],1
            g2.AddRange(BitConverter.GetBytes(caveAddr + DATA_GHOST));
            g2.AddRange(new byte[] { 0x01, 0x00, 0x00, 0x00 });
            g2.AddRange(new byte[] { 0xA1 });                         // mov eax,[开关]
            g2.AddRange(BitConverter.GetBytes(caveAddr + DATA_GALE));
            g2.AddRange(new byte[] { 0x85, 0xC0 });                   // test eax,eax
            g2.AddRange(new byte[] { 0x75, 0x0B });                   // jne skip(50)
            g2.AddRange(new byte[] { 0x89, 0x8F, 0xEC, 0x00, 0x00, 0x00 }); // mov [edi+0xec],ecx
            g2.AddRange(new byte[] { 0xE9 });
            g2.AddRange(BitConverter.GetBytes((b + 0x140AD) - (caveAddr + CAVE_GALE2 + 50)));
            g2.AddRange(new byte[] { 0xE9 });
            g2.AddRange(BitConverter.GetBytes((b + 0x140AD) - (caveAddr + CAVE_GALE2 + 55)));
            g2.ToArray().CopyTo(full, CAVE_GALE2);
        }
        // 疾风步：追尾/撞击的速度改写只对 AI 生效
        BuildGaleStore(b, caveAddr, caveAddr + DATA_GALE,
            new byte[] { 0x89, 0x87, 0xEC, 0x00, 0x00, 0x00 }, 0x132DC, CAVE_GALE5).CopyTo(full, CAVE_GALE5);
        BuildGaleStore(b, caveAddr, caveAddr + DATA_GALE,
            new byte[] { 0x89, 0x87, 0xEC, 0x00, 0x00, 0x00 }, 0x132F5, CAVE_GALE6).CopyTo(full, CAVE_GALE6);
        // 大运：每帧末（玩家物理更新收尾，游戏线程内）处理撞下车与汽车抛飞
        {
            var r = new System.Collections.Generic.List<byte>();
            var lbl = new System.Collections.Generic.Dictionary<string, int>();
            var fnames = new System.Collections.Generic.List<string>();
            var fpos = new System.Collections.Generic.List<int>();
            Action<string> mark = n => { lbl[n] = r.Count; };
            Action<byte, string> jcc = (cc, n) =>
            {
                r.Add(0x0F); r.Add(cc);
                fpos.Add(r.Count); fnames.Add(n);
                r.AddRange(new byte[4]);
            };
            Action<string> jmp = n =>
            {
                r.Add(0xE9);
                fpos.Add(r.Count); fnames.Add(n);
                r.AddRange(new byte[4]);
            };
            Action<uint> dw = v => r.AddRange(BitConverter.GetBytes(v));

            r.Add(0x60);                                              // pushad
            r.AddRange(new byte[] { 0x83, 0x3D });                    // cmp dword [大运开关],0
            dw(caveAddr + DATA_RUN);
            r.Add(0x00);
            jcc(0x84, "done");                                        // je done
            // 撞下车：对象必须仍处于骑行状态，且骑手指针、血量表指针有效
            r.AddRange(new byte[] { 0xA1 });                          // mov eax,[待撞对象]
            dw(caveAddr + DATA_KNOCK);
            r.AddRange(new byte[] { 0x85, 0xC0 });                    // test eax,eax
            jcc(0x84, "car");
            r.AddRange(new byte[] { 0x83, 0xB8, 0xF4, 0x02, 0x00, 0x00, 0x00 }); // cmp [eax+0x2f4],0
            jcc(0x85, "car");
            r.AddRange(new byte[] { 0x83, 0xB8, 0xF0, 0x02, 0x00, 0x00, 0x00 }); // cmp [eax+0x2f0],0
            jcc(0x84, "car");
            r.AddRange(new byte[] { 0x81, 0xB8, 0xFC, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00 }); // cmp [eax+0x2fc],0x10000
            jcc(0x82, "car");                                     // jb car（骑手指针无效）
            r.AddRange(new byte[] { 0x8B, 0x88, 0xFC, 0x02, 0x00, 0x00 }); // mov ecx,[eax+0x2fc]
            r.AddRange(new byte[] { 0x81, 0xB9, 0xE0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00 }); // cmp [ecx+0x1e0],0x10000
            jcc(0x82, "car");                                     // jb car（血量表指针无效）
            r.AddRange(new byte[] { 0xC7, 0x05 });                    // mov [待撞对象],0
            dw(caveAddr + DATA_KNOCK); dw(0);
            r.AddRange(new byte[] { 0x6A, 0x04 });                    // push 4（伤害类型）
            r.AddRange(new byte[] { 0x6A, 0x00 });                    // push 0（车况伤害）
            r.AddRange(new byte[] { 0x8B, 0xC8 });                    // mov ecx,eax
            r.AddRange(new byte[] { 0xBA, 0x00, 0x00, 0x10, 0x00 });  // mov edx,0x100000（血量伤害）
            r.Add(0xE8);                                              // call 伤害函数
            r.AddRange(BitConverter.GetBytes((b + 0x13610) - (caveAddr + (uint)CAVE_RUN + (uint)(r.Count + 4))));

            // 汽车抛飞：只改高度字段，全部在游戏线程内完成，避免与汽车回收逻辑竞态
            mark("car");
            r.AddRange(new byte[] { 0x83, 0x3D });                    // cmp dword [抛飞锁],1
            dw(caveAddr + DATA_CARLOCK); r.Add(0x01);
            jcc(0x85, "done");                                        // jne done
            r.AddRange(new byte[] { 0xA1 });                          // mov eax,[待抛飞汽车]
            dw(caveAddr + DATA_CAR);
            r.AddRange(new byte[] { 0x85, 0xC0 });                    // test eax,eax
            jcc(0x84, "abort");
            r.AddRange(new byte[] { 0x8B, 0x90, 0xC4, 0x00, 0x00, 0x00 }); // mov edx,[eax+0xc4]
            r.AddRange(new byte[] { 0xF6, 0xC2, 0x10 });              // test dl,0x10（确认仍是汽车）
            jcc(0x84, "abort");
            r.AddRange(new byte[] { 0x8B, 0x0D });                    // mov ecx,[抛飞进度]
            dw(caveAddr + DATA_CARP);
            r.AddRange(new byte[] { 0x85, 0xC9 });                    // test ecx,ecx
            jcc(0x85, "anim");
            r.AddRange(new byte[] { 0x8B, 0x48, 0x20 });              // mov ecx,[eax+0x20]（记录起始高度）
            r.AddRange(new byte[] { 0x89, 0x0D });
            dw(caveAddr + DATA_CARZ);
            r.AddRange(new byte[] { 0xC7, 0x05 });                    // mov [抛飞进度],1
            dw(caveAddr + DATA_CARP); dw(1);
            jmp("done");
            mark("anim");
            r.AddRange(new byte[] { 0x81, 0xF9 });                    // cmp ecx,40
            dw((uint)CAR_STEPS);
            jcc(0x83, "finish");                                      // jae finish
            r.AddRange(new byte[] { 0x81, 0xF9 });                    // cmp ecx,8
            dw(8);
            jcc(0x86, "go");                                          // jbe go（前 8 帧不做玩家高度判断）
            r.AddRange(new byte[] { 0x8B, 0x15 });                    // mov edx,[玩家全局]
            dw(b + OFF_PLAYER_GLOBAL);
            r.AddRange(new byte[] { 0x85, 0xD2 });                    // test edx,edx
            jcc(0x84, "go");
            r.AddRange(new byte[] { 0x8B, 0x92, 0x20, 0x00, 0x00, 0x00 }); // mov edx,[edx+0x20]（玩家高度）
            r.AddRange(new byte[] { 0x2B, 0x90, 0x20, 0x00, 0x00, 0x00 }); // sub edx,[eax+0x20]（减去汽车高度）
            r.AddRange(new byte[] { 0x81, 0xFA, 0x00, 0x20, 0x00, 0x00 }); // cmp edx,0x2000
            jcc(0x8F, "finish");                                      // jg finish（玩家明显高于汽车才提前结束）
            mark("go");
            r.AddRange(new byte[] { 0x8B, 0x0D });                    // mov ecx,[起始高度]
            dw(caveAddr + DATA_CARZ);
            r.AddRange(new byte[] { 0x8B, 0x15 });                    // mov edx,[抛飞进度]
            dw(caveAddr + DATA_CARP);
            r.AddRange(new byte[] { 0x03, 0x0C, 0x95 });              // add ecx,[高度表+edx*4]
            dw(caveAddr + DATA_CARTAB);
            r.AddRange(new byte[] { 0x89, 0x48, 0x20 });              // mov [eax+0x20],ecx
            r.AddRange(new byte[] { 0x89, 0x48, 0x34 });              // mov [eax+0x34],ecx
            r.AddRange(new byte[] { 0xFF, 0x05 });                    // inc [抛飞进度]
            dw(caveAddr + DATA_CARP);
            jmp("done");
            mark("finish");
            r.AddRange(new byte[] { 0x8B, 0x0D });                    // mov ecx,[起始高度]
            dw(caveAddr + DATA_CARZ);
            r.AddRange(new byte[] { 0x89, 0x48, 0x20 });              // mov [eax+0x20],ecx
            r.AddRange(new byte[] { 0x89, 0x48, 0x34 });              // mov [eax+0x34],ecx
            mark("abort");
            r.AddRange(new byte[] { 0xC7, 0x05 });                    // mov [抛飞锁],0
            dw(caveAddr + DATA_CARLOCK); dw(0);
            r.AddRange(new byte[] { 0xC7, 0x05 });                    // mov [待抛飞汽车],0
            dw(caveAddr + DATA_CAR); dw(0);
            mark("done");
            r.Add(0x61);                                              // popad
            r.AddRange(new byte[] { 0x8B, 0x4D, 0xFC });              // mov ecx,[ebp-4]
            r.AddRange(new byte[] { 0x5F, 0x5E });                    // pop edi; pop esi
            r.Add(0xE9);                                              // jmp 0x1342D（原流程）
            int tail = r.Count;
            r.AddRange(new byte[4]);

            byte[] stub = r.ToArray();
            for (int i = 0; i < fpos.Count; i++)
                BitConverter.GetBytes(lbl[fnames[i]] - (fpos[i] + 4)).CopyTo(stub, fpos[i]);
            BitConverter.GetBytes((b + 0x1342D) - (caveAddr + (uint)CAVE_RUN + (uint)(tail + 4))).CopyTo(stub, tail);
            stub.CopyTo(full, CAVE_RUN);
        }
        // 疾风步：读取地表阻力系数前，若开关打开且当前是玩家车，则强制用赛道系数 0
        {
            var s = new System.Collections.Generic.List<byte>();
            s.AddRange(new byte[] { 0x83, 0x3D });                     // cmp dword [疾风步],0
            s.AddRange(BitConverter.GetBytes(caveAddr + DATA_GALE));
            s.AddRange(new byte[] { 0x00 });
            s.AddRange(new byte[] { 0x74, 0x0E });                     // je normal(23)
            s.AddRange(new byte[] { 0x8B, 0x15 });                     // mov edx,[玩家全局]
            s.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            s.AddRange(new byte[] { 0x3B, 0xDA });                     // cmp ebx,edx
            s.AddRange(new byte[] { 0x75, 0x04 });                     // jne normal(23)
            s.AddRange(new byte[] { 0x33, 0xC0 });                     // xor eax,eax（赛道系数）
            s.AddRange(new byte[] { 0xEB, 0x07 });                     // jmp 读表之后(30)
            // normal:
            s.AddRange(new byte[] { 0x0F, 0xBE, 0x80 });               // movsx eax,byte [eax+0x596618]
            s.AddRange(BitConverter.GetBytes(b + 0x196618));
            // after:
            s.AddRange(new byte[] { 0x0F, 0xAF, 0xC8 });               // imul ecx,eax
            s.AddRange(new byte[] { 0x89, 0x83, 0x58, 0x01, 0x00, 0x00 }); // mov [ebx+0x158],eax
            s.AddRange(new byte[] { 0xC1, 0xF9, 0x0E });               // sar ecx,0xe
            s.AddRange(new byte[] { 0x03, 0x8B, 0x54, 0x01, 0x00, 0x00 }); // add ecx,[ebx+0x154]
            s.AddRange(new byte[] { 0xE9 });                           // jmp 回原流程
            s.AddRange(BitConverter.GetBytes((b + 0x4CBBE) - (caveAddr + CAVE_SURF + 53)));
            s.ToArray().CopyTo(full, CAVE_SURF);
        }
        // 大运：玩家与汽车配对时直接返回；同时记录汽车，供后续抛飞
        {
            var p = new System.Collections.Generic.List<byte>();
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [大运],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_RUN));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0x74, 0x6D });                 // je normal(118)
            p.AddRange(new byte[] { 0xA1 });                       // mov eax,[玩家全局]
            p.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            p.AddRange(new byte[] { 0x85, 0xC0 });                 // test eax,eax（菜单/未进入比赛）
            p.AddRange(new byte[] { 0x74, 0x64 });                 // je normal(118)
            p.AddRange(new byte[] { 0x3B, 0xF8 });                 // cmp edi,eax
            p.AddRange(new byte[] { 0x74, 0x17 });                 // je aPlayer(45)
            p.AddRange(new byte[] { 0x3B, 0xF0 });                 // cmp esi,eax
            p.AddRange(new byte[] { 0x74, 0x20 });                 // je bPlayer(58)
            p.AddRange(new byte[] { 0x8B, 0x80, 0xFC, 0x02, 0x00, 0x00 }); // mov eax,[eax+0x2fc]（骑手碰撞体）
            p.AddRange(new byte[] { 0x3B, 0xF8 });                 // cmp edi,eax
            p.AddRange(new byte[] { 0x74, 0x09 });                 // je aPlayer(45)
            p.AddRange(new byte[] { 0x3B, 0xF0 });                 // cmp esi,eax
            p.AddRange(new byte[] { 0x74, 0x12 });                 // je bPlayer(58)
            p.AddRange(new byte[] { 0xE9 });
            p.AddRange(BitConverter.GetBytes(73));                  // jmp normal(118)
            // aPlayer(45)
            p.AddRange(new byte[] { 0xF6, 0x86, 0xC4, 0x00, 0x00, 0x00, 0x10 }); // test [esi+0xc4],0x10
            p.AddRange(new byte[] { 0x74, 0x40 });                 // je normal(118)
            p.AddRange(new byte[] { 0x89, 0xF0 });                 // mov eax,esi
            p.AddRange(new byte[] { 0xEB, 0x0B });                 // jmp checkLock(69)
            // bPlayer(58)
            p.AddRange(new byte[] { 0xF6, 0x87, 0xC4, 0x00, 0x00, 0x00, 0x10 }); // test [edi+0xc4],0x10
            p.AddRange(new byte[] { 0x74, 0x33 });                 // je normal(118)
            p.AddRange(new byte[] { 0x89, 0xF8 });                 // mov eax,edi
            // checkLock(69)
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [抛飞锁],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARLOCK));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0x75, 0x23 });                 // jne exit(113)
            p.AddRange(new byte[] { 0xA3 });                       // mov [待抛飞汽车],eax
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CAR));
            p.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 }); // 暂停：不再直接改汽车位置/高度，避免路段不一致崩溃
            p.AddRange(new byte[] { 0xC7, 0x05 });                 // mov dword [撞车音效],0（允许播放一次）
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARSOUND));
            p.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x00 });
            p.AddRange(new byte[] { 0xC7, 0x05 });                 // mov dword [抛飞锁],1
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARLOCK));
            p.AddRange(new byte[] { 0x01, 0x00, 0x00, 0x00 });
            // exit(103)
            p.AddRange(new byte[] { 0xE9 });
            p.AddRange(BitConverter.GetBytes((b + 0x4936C) - (caveAddr + CAVE_CARPAIR + 118)));
            // normal(118)
            p.AddRange(new byte[] { 0x39, 0xB7, 0x44, 0x01, 0x00, 0x00 }); // cmp [edi+0x144],esi
            p.AddRange(new byte[] { 0xE9 });
            p.AddRange(BitConverter.GetBytes((b + 0x48B22) - (caveAddr + CAVE_CARPAIR + 129)));
            p.ToArray().CopyTo(full, CAVE_CARPAIR);
        }
        // 大运：玩家摩托车回调里，对方是汽车时直接跳到原本的收尾
        {
            var p = new System.Collections.Generic.List<byte>();
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [大运],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_RUN));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0x74, 0x55 });                 // je normal(94)
            p.AddRange(new byte[] { 0xA1 });                       // mov eax,[玩家全局]
            p.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            p.AddRange(new byte[] { 0x3B, 0xF8 });                 // cmp edi,eax
            p.AddRange(new byte[] { 0x75, 0x4C });                 // jne normal(94)
            p.AddRange(new byte[] { 0x8B, 0x83, 0xC4, 0x00, 0x00, 0x00 }); // mov eax,[ebx+0xc4]
            p.AddRange(new byte[] { 0xA8, 0x10 });                 // test al,0x10
            p.AddRange(new byte[] { 0x74, 0x42 });                 // je normal(94)
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [撞车音效],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARSOUND));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0x75, 0x34 });                 // jne skipSound(89)
            p.AddRange(new byte[] { 0xC7, 0x05 });                 // mov dword [撞车音效],2（标记由摩托车钩子发声）
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARSOUND));
            p.AddRange(new byte[] { 0x02, 0x00, 0x00, 0x00 });
            p.AddRange(new byte[] { 0x60 });                       // pushad
            // 第一层：0x02 CRASHHAR（硬碰撞）
            p.AddRange(new byte[] { 0x8D, 0x87, 0xEC, 0x00, 0x00, 0x00, 0x50 }); // lea eax,[edi+0xec]; push eax
            p.AddRange(new byte[] { 0x8D, 0x57, 0x1C });           // lea edx,[edi+0x1c]
            p.AddRange(new byte[] { 0xB9, 0x02, 0x00, 0x00, 0x00 }); // mov ecx,0x02
            p.AddRange(new byte[] { 0xE8 });                       // call 0x46C70
            p.AddRange(BitConverter.GetBytes((b + 0x46C70) - (caveAddr + CAVE_CARBIKE + 68)));
            // 第二层：0x00 CRASHLIT（轻碰尾音）
            p.AddRange(new byte[] { 0x8D, 0x87, 0xEC, 0x00, 0x00, 0x00, 0x50 }); // lea eax,[edi+0xec]; push eax
            p.AddRange(new byte[] { 0x8D, 0x57, 0x1C });           // lea edx,[edi+0x1c]
            p.AddRange(new byte[] { 0xB9, 0x00, 0x00, 0x00, 0x00 }); // mov ecx,0x00
            p.AddRange(new byte[] { 0xE8 });                       // call 0x46C70
            p.AddRange(BitConverter.GetBytes((b + 0x46C70) - (caveAddr + CAVE_CARBIKE + 88)));
            p.AddRange(new byte[] { 0x61 });                       // popad
            // skipSound(89)
            p.AddRange(new byte[] { 0xE9 });                       // jmp 收尾 0x13385
            p.AddRange(BitConverter.GetBytes((b + 0x13385) - (caveAddr + CAVE_CARBIKE + 94)));
            // normal(94)
            p.AddRange(new byte[] { 0x83, 0xBB, 0xC4, 0x00, 0x00, 0x00, 0x02 }); // cmp [ebx+0xc4],2
            p.AddRange(new byte[] { 0xE9 });
            p.AddRange(BitConverter.GetBytes((b + 0x12E0E) - (caveAddr + CAVE_CARBIKE + 106)));
            p.ToArray().CopyTo(full, CAVE_CARBIKE);
        }
        // 大运：玩家骑手碰撞体回调里，对方是汽车时直接跳到原本的收尾
        {
            var p = new System.Collections.Generic.List<byte>();
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [大运],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_RUN));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0x74, 0x46 });                 // je normal(79)
            p.AddRange(new byte[] { 0x8B, 0x87, 0xC4, 0x01, 0x00, 0x00 }); // mov eax,[edi+0x1c4]
            p.AddRange(new byte[] { 0x3B, 0x05 });                 // cmp eax,[玩家全局]
            p.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
            p.AddRange(new byte[] { 0x75, 0x38 });                 // jne normal(79)
            p.AddRange(new byte[] { 0x8B, 0x86, 0xC4, 0x00, 0x00, 0x00 }); // mov eax,[esi+0xc4]
            p.AddRange(new byte[] { 0xA8, 0x10 });                 // test al,0x10
            p.AddRange(new byte[] { 0x74, 0x2E });                 // je normal(79)
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [撞车音效],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARSOUND));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0xEB, 0x20 });                 // jmp exit(74)：骑手钩子不发声，交给摩托车钩子用车的速度入队
            p.AddRange(new byte[] { 0xC7, 0x05 });                 // mov dword [撞车音效],1
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_CARSOUND));
            p.AddRange(new byte[] { 0x01, 0x00, 0x00, 0x00 });
            // 播放原版玩家碰撞音效（id=4），参数与原 0x13F80 一致
            p.AddRange(new byte[] { 0x60 });                       // pushad
            p.AddRange(new byte[] { 0x8D, 0x87, 0xEC, 0x00, 0x00, 0x00, 0x50 }); // lea eax,[edi+0xec]; push eax（传速度地址）
            p.AddRange(new byte[] { 0x8D, 0x57, 0x1C });           // lea edx,[edi+0x1c]
            p.AddRange(new byte[] { 0xB9, 0x14, 0x00, 0x00, 0x00 }); // mov ecx,0x14（原版撞击音，测试旁路播放）
            p.AddRange(new byte[] { 0xE8 });                       // call 0x46C70（入队音效）
            p.AddRange(BitConverter.GetBytes((b + 0x46C70) - (caveAddr + CAVE_CARRIDER + 73)));
            p.AddRange(new byte[] { 0x61 });                       // popad
            // exit(74)
            p.AddRange(new byte[] { 0xE9 });                       // jmp 收尾 0x141d2
            p.AddRange(BitConverter.GetBytes((b + 0x141D2) - (caveAddr + CAVE_CARRIDER + 79)));
            // normal(79)
            p.AddRange(new byte[] { 0x83, 0xBE, 0xC4, 0x00, 0x00, 0x00, 0x02 }); // cmp [esi+0xc4],2
            p.AddRange(new byte[] { 0xE9 });
            p.AddRange(BitConverter.GetBytes((b + 0x13F97) - (caveAddr + CAVE_CARRIDER + 91)));
            p.ToArray().CopyTo(full, CAVE_CARRIDER);
        }
        // 大运：跳过汽车被撞回调，避免它设置 0xF0 帧后自动消失的计时器
        {
            var p = new System.Collections.Generic.List<byte>();
            p.AddRange(new byte[] { 0x83, 0x3D });                 // cmp dword [大运],0
            p.AddRange(BitConverter.GetBytes(caveAddr + DATA_RUN));
            p.AddRange(new byte[] { 0x00 });
            p.AddRange(new byte[] { 0x75, 0x0A });                 // jne ret(19)
            p.AddRange(new byte[] { 0xA0 });                       // mov al,[0x618059]
            p.AddRange(BitConverter.GetBytes(b + 0x218059));
            p.AddRange(new byte[] { 0xE9 });                       // jmp 0x6A605
            p.AddRange(BitConverter.GetBytes((b + 0x6A605) - (caveAddr + CAVE_CARCB + 19)));
            // ret(19)
            p.AddRange(new byte[] { 0xC3 });
            p.ToArray().CopyTo(full, CAVE_CARCB);
        }
        // 测试：句柄等于 0x14 的样本时，跳过 0x28BF6 和 0x28BFC 两个“未就绪”早退
        {
            var p = new System.Collections.Generic.List<byte>();
            p.AddRange(new byte[] { 0x3B, 0x3D });                 // cmp edi,[0x6162AC]
            p.AddRange(BitConverter.GetBytes(b + 0x2162AC));
            p.AddRange(new byte[] { 0x0F, 0x84 });                 // je crash(25)
            p.AddRange(BitConverter.GetBytes((uint)((caveAddr + CAVE_SNDREADY + 25) - (caveAddr + CAVE_SNDREADY + 12))));
            p.AddRange(new byte[] { 0x85, 0xC0 });                 // test eax,eax
            p.AddRange(new byte[] { 0x0F, 0x85 });                 // jne ret(30)
            p.AddRange(BitConverter.GetBytes((uint)((caveAddr + CAVE_SNDREADY + 30) - (caveAddr + CAVE_SNDREADY + 20))));
            p.AddRange(new byte[] { 0xE9 });                       // jmp 0x28BFC
            p.AddRange(BitConverter.GetBytes((b + 0x28BFC) - (caveAddr + CAVE_SNDREADY + 25)));
            // crash(25)
            p.AddRange(new byte[] { 0xE9 });                       // jmp 0x28C06（跳过两个早退）
            p.AddRange(BitConverter.GetBytes((b + 0x28C06) - (caveAddr + CAVE_SNDREADY + 30)));
            // ret(30)
            p.AddRange(new byte[] { 0xE9 });                       // jmp 0x28CA4（原早退）
            p.AddRange(BitConverter.GetBytes((b + 0x28CA4) - (caveAddr + CAVE_SNDREADY + 35)));
            p.ToArray().CopyTo(full, CAVE_SNDREADY);
        }
        // 超级拳：远端推进点。命中淘汰表时只把推进量 edi 清零，后续节点处理照常进行。
        // 淘汰表按对象指针哈希，不依赖 +0x328 编号，因此不受 255 上限和编号回绕影响。
        {
            var p = new List<byte>();
            p.AddRange(new byte[] { 0x50, 0x51, 0x52 });            // push eax/ecx/edx
            p.AddRange(new byte[] { 0x83, 0xBE, 0xC4, 0x00, 0x00, 0x00, 0x04 }); // cmp dword [esi+0xc4],4（只处理骑手）
            int jnAt = p.Count;
            p.AddRange(new byte[] { 0x75, 0x00 });                  // jne normal
            p.AddRange(new byte[] { 0x8B, 0xC6 });                  // mov eax,esi
            p.AddRange(new byte[] { 0xC1, 0xE8, 0x04 });            // shr eax,4
            p.AddRange(new byte[] { 0x25 });                        // and eax,ELIM_HASH_MASK
            p.AddRange(BitConverter.GetBytes((uint)ELIM_HASH_MASK));
            p.AddRange(new byte[] { 0x8B, 0x0C, 0x85 });            // mov ecx,[淘汰表+eax*4]
            p.AddRange(BitConverter.GetBytes(elimTableAddr));
            p.AddRange(new byte[] { 0x3B, 0xCE });                  // cmp ecx,esi
            int jcAt = p.Count;
            p.AddRange(new byte[] { 0x75, 0x00 });                  // jne normal
            p.AddRange(new byte[] { 0x33, 0xFF });                  // xor edi,edi（不推进）
            int normalAt = p.Count;
            p.AddRange(new byte[] { 0x5A, 0x59, 0x58 });            // pop edx/ecx/eax
            p.AddRange(new byte[] { 0x01, 0xBE, 0x08, 0x03, 0x00, 0x00 }); // add [esi+0x308],edi
            p.AddRange(new byte[] { 0x29, 0xBB, 0xF8, 0x01, 0x00, 0x00 }); // sub [ebx+0x1f8],edi
            p.AddRange(new byte[] { 0x01, 0x7E, 0x1C });            // add [esi+0x1c],edi
            p.AddRange(new byte[] { 0x8B, 0x46, 0x1C });            // mov eax,[esi+0x1c]
            p.AddRange(new byte[] { 0x89, 0x43, 0x1C });            // mov [ebx+0x1c],eax
            p.Add(0xE9);                                            // jmp 0x415D6A
            int j1 = p.Count;
            p.AddRange(new byte[4]);
            byte[] stub = p.ToArray();
            stub[jnAt + 1] = (byte)(normalAt - (jnAt + 2));
            stub[jcAt + 1] = (byte)(normalAt - (jcAt + 2));
            BitConverter.GetBytes((b + 0x15D6A) - (caveAddr + (uint)CAVE_FARADV + (uint)(j1 + 4))).CopyTo(stub, j1);
            stub.CopyTo(full, CAVE_FARADV);
        }
        IntPtr written;
        if (!Native.WriteProcessMemory(h, cave, full, full.Length, out written))
        {
            Native.VirtualFreeEx(h, cave, IntPtr.Zero, Native.MEM_RELEASE);
            Native.CloseHandle(h);
            err = "写入代码失败。";
            return false;
        }

        for (int i = 0; i < Sites.Length; i++)
        {
            if (!PatchJump(h, b + Sites[i].Rva, caveAddr + (uint)Sites[i].CaveOff, Sites[i].Len))
            {
                Native.VirtualFreeEx(h, cave, IntPtr.Zero, Native.MEM_RELEASE);
                Native.CloseHandle(h);
                err = "写入补丁失败（" + i + "）。";
                return false;
            }
        }

        // 警察抓人相关补丁改为开关控制，见 ApplyNoCatch

        _proc = h;
        _pid = pid;
        _base = b;
        _cave = caveAddr;
        _elimTable = elimTableAddr;
        _hitAt.Clear();
        _elim.Clear();
        _attached = true;
        _racerInjected = false;
        _racerInjectedV = 0;
        _racerFailLogged = false;
        _roadStub = 0;
        _roadStubW = 0;
        WriteCarFlyTable();
        PushConfig();
        RefreshStatus();
        return true;
    }

    static bool PatchJump(IntPtr h, uint site, uint dest, int len)
    {
        byte[] buf = new byte[len];
        buf[0] = 0xE9;
        BitConverter.GetBytes((int)(dest - (site + 5))).CopyTo(buf, 1);
        for (int i = 5; i < len; i++) buf[i] = 0x90;

        uint old;
        if (!Native.VirtualProtectEx(h, (IntPtr)site, (IntPtr)len, Native.PAGE_EXECUTE_READWRITE, out old))
            return false;
        IntPtr written;
        bool ok = Native.WriteProcessMemory(h, (IntPtr)site, buf, len, out written);
        Native.VirtualProtectEx(h, (IntPtr)site, (IntPtr)len, old, out old);
        return ok;
    }

    // 疾风步通用块：edi 是玩家骑手且开关打开时，跳过原指令（冲量/侧推），否则原样执行
    static byte[] BuildGaleStore(uint b, uint caveAddr, uint flagAddr, byte[] orig, uint afterRva, int chunkOff)
    {
        var l = new System.Collections.Generic.List<byte>();
        l.AddRange(new byte[] { 0x8B, 0x0D });                       // mov ecx,[玩家全局]
        l.AddRange(BitConverter.GetBytes(b + OFF_PLAYER_GLOBAL));
        l.AddRange(new byte[] { 0x3B, 0xF9 });                       // cmp ecx,edi
        l.AddRange(new byte[] { 0x75, 0x0A });                       // jne orig(20)
        l.AddRange(new byte[] { 0x8B, 0x0D });                       // mov ecx,[开关]
        l.AddRange(BitConverter.GetBytes(flagAddr));
        l.AddRange(new byte[] { 0x85, 0xC9 });                       // test ecx,ecx
        l.AddRange(new byte[] { 0x75, 0x0B });                       // jne skip(31)
        l.AddRange(orig);
        while (l.Count < 26) l.Add(0x90);
        l.AddRange(new byte[] { 0xE9 });
        l.AddRange(BitConverter.GetBytes((b + afterRva) - (caveAddr + (uint)chunkOff + 31)));
        l.AddRange(new byte[] { 0x83, 0x3D });                       // cmp dword [锁定帧数],0
        l.AddRange(BitConverter.GetBytes(caveAddr + DATA_GLOCK));
        l.AddRange(new byte[] { 0x00 });
        l.AddRange(new byte[] { 0x7F, 0x08 });                       // jg have(48)
        l.AddRange(new byte[] { 0x8B, 0x47, 0x28 });                 // mov eax,[edi+0x28]
        l.AddRange(new byte[] { 0xA3 });                             // mov [锁定位置],eax
        l.AddRange(BitConverter.GetBytes(caveAddr + DATA_GLAT));
        l.AddRange(new byte[] { 0xC7, 0x05 });                       // mov dword [锁定帧数],24
        l.AddRange(BitConverter.GetBytes(caveAddr + DATA_GLOCK));
        l.AddRange(new byte[] { 0x18, 0x00, 0x00, 0x00 });
        l.AddRange(new byte[] { 0xE9 });
        l.AddRange(BitConverter.GetBytes((b + afterRva) - (caveAddr + (uint)chunkOff + 63)));
        return l.ToArray();
    }

    static byte[] ReadBytes(IntPtr h, uint addr, int len)
    {
        byte[] buf = new byte[len];
        IntPtr read;
        if (!Native.ReadProcessMemory(h, (IntPtr)addr, buf, len, out read)) return null;
        return buf;
    }

    static bool BytesEqual(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    static bool BytesEqual(byte[] a, byte[] b, int len)
    {
        if (a == null || b == null || len < 0 || a.Length < len || b.Length < len) return false;
        for (int i = 0; i < len; i++) if (a[i] != b[i]) return false;
        return true;
    }

    void PushConfig()
    {
        if (lblMult != null) lblMult.Text = "×" + trkAttack.Value;
        if (trkRegen != null)
        {
            _regenMult = trkRegen.Value;
            bool nf = chkNitro.Checked;
            if (nf && !_nitroFreeze) { _nitroPlayer = 0; _nitroLock = 0; }
            _nitroFreeze = nf;
            _nitroNoCd = chkNitroCd != null && chkNitroCd.Checked;
            _autoWeapon = chkWeapon.Checked;
            _weaponType = rdoWhip.Checked ? 2 : 1;
            _pinCond = chkCond.Checked;
            _downOut = chkDownOut != null && chkDownOut.Checked;
            _superHand = chkHand != null && chkHand.Checked;
            _gale = chkGale != null && chkGale.Checked;
            _runOver = chkTruck != null && chkTruck.Checked;
            lblRegen.Text = trkRegen.Value == 0 ? "关闭" : ("×" + trkRegen.Value);
        }
        if (!_attached || _proc == IntPtr.Zero) return;
        WriteInt(_cave + DATA_NF, chkNeverFall.Checked ? 1 : 0);
        WriteInt(_cave + DATA_MULT, trkAttack.Value);
        ApplyNoCatch(chkNoBust.Checked);
        ApplyWalkSpeed();
        WritePlayerBike();
        ForcePlayerBikeField();
        WriteInt(_cave + DATA_HAND, _superHand ? 1 : 0);
        WriteInt(_cave + DATA_GALE, _gale ? 1 : 0);
        WriteInt(_cave + DATA_RUN, _runOver ? 1 : 0);
        if (!_downOut) ClearElimState();
        // 车手数量：14 保持原版；>14 走注入式多车手扩展（需要重启游戏/在菜单附加时生效）
        if (_racerAi <= 14)
        {
            if (!_racerInjected)
                WriteCodeBytes(_base + 0x1547F, BitConverter.GetBytes((uint)(_racerAi + 2)));
        }
        else
            ApplyRacerInjection();
        ApplyRoadWidth();
        if (!_runOver)
        {
            WriteInt(_cave + DATA_KNOCK, 0);
            WriteInt(_cave + DATA_CAR, 0);
            WriteInt(_cave + DATA_CARLOCK, 0);
            WriteInt(_cave + DATA_CARP, 0);
        }
    }

    static readonly int[] WalkDiv = new int[] { 1, 5, 10, 20, 100 };
    // 两个步行速度写入点（玩家/通用各一份），都是 mov [reg+0xec], 0x4b0
    static readonly uint[] WalkSpeedImm = new uint[] { 0x1A132, 0x17EDD };

    void ApplyWalkSpeed()
    {
        if (!_attached || _proc == IntPtr.Zero) return;
        int idx = cmbWalk == null ? 0 : cmbWalk.SelectedIndex;
        if (idx < 0 || idx >= WalkDiv.Length) idx = 0;
        uint v = (uint)(0x4B0 * WalkDiv[idx]);
        for (int i = 0; i < WalkSpeedImm.Length; i++)
            WriteCodeBytes(_base + WalkSpeedImm[i], BitConverter.GetBytes(v));
    }

    bool WriteCodeBytes(uint addr, byte[] data)
    {
        if (!_attached || _proc == IntPtr.Zero) return false;
        byte[] cur = ReadBytes(_proc, addr, data.Length);
        if (cur == null || BytesEqual(cur, data)) return false;
        uint op;
        IntPtr ow;
        Native.VirtualProtectEx(_proc, (IntPtr)addr, (IntPtr)data.Length, Native.PAGE_EXECUTE_READWRITE, out op);
        Native.WriteProcessMemory(_proc, (IntPtr)addr, data, data.Length, out ow);
        Native.VirtualProtectEx(_proc, (IntPtr)addr, (IntPtr)data.Length, op, out op);
        return true;
    }

    void ApplyNoCatch(bool on)
    {
        if (!_attached || _proc == IntPtr.Zero) return;
        bool changed = false;
        byte dist = (byte)(on ? 0x00 : 0x50);
        for (int i = 0; i < CatchDistImm.Length; i++)
            changed |= WriteCodeBytes(_base + CatchDistImm[i], new byte[] { dist });
        byte state = (byte)(on ? 0xEB : 0x75);
        for (int i = 0; i < CatchStateJne.Length; i++)
            changed |= WriteCodeBytes(_base + CatchStateJne[i], new byte[] { state });
        changed |= WriteCodeBytes(_base + OFF_BUST_CALL, on ? BustCallNop : BustCallOrig);
        if (changed) Log(on ? "防抓：已开启" : "防抓：已关闭");
    }

    void WriteInt(uint addr, int value)
    {
        IntPtr written;
        Native.WriteProcessMemory(_proc, (IntPtr)addr, BitConverter.GetBytes(value), 4, out written);
    }

    static uint ReadUInt(IntPtr h, uint addr)
    {
        byte[] b = ReadBytes(h, addr, 4);
        return b == null ? 0 : BitConverter.ToUInt32(b, 0);
    }

    static int ReadInt(IntPtr h, uint addr)
    {
        byte[] b = ReadBytes(h, addr, 4);
        return b == null ? 0 : BitConverter.ToInt32(b, 0);
    }

    void RefreshStatus()
    {
        if (_attached && !ProcessAlive(_pid))
        {
            _attached = false;
            _proc = IntPtr.Zero;
            _cave = 0;
            _laneBackup.Clear();
            _lanePlayer = 0;
            _racerInjected = false;
            _racerInjectedV = 0;
            _racerFailLogged = false;
            _suspendedLaunch = false;
            _racerBaked = false;
            _bikeSlotAddr = 0;
            _bikeLogged = false;
            _bikeFieldLogged = false;
            _bikeForcedPlayer = 0;
            _bikeForcedModel = -1;
            _roadStub = 0;
        _roadStubW = 0;
            if (!string.IsNullOrEmpty(_modExePath))
            {
                try { File.Delete(_modExePath); } catch { }
                _modExePath = null;
            }
            Log("游戏已退出，修改失效。");
        }

        Process[] ps = FindGameProcesses();
        if (!_attached)
        {
            // 每 2 秒自动重试附加（游戏可能刚启动、模块尚未就绪）
            if (ps.Length > 0 && (DateTime.Now - _lastTry).TotalSeconds > 2)
            {
                _lastTry = DateTime.Now;
                AttachGame(false);
                return;
            }
            lblStatus.Text = ps.Length > 0
                ? "状态：检测到游戏但未附加 — " + (_lastErr.Length > 0 ? _lastErr : "重试中")
                : "状态：未检测到游戏进程";
            lblStatus.ForeColor = Color.OrangeRed;
            return;
        }

        lblStatus.ForeColor = Color.DimGray;
        PushConfig();
        uint player = ReadUInt(_proc, _base + OFF_PLAYER_GLOBAL);
        uint cntC = ReadUInt(_proc, _cave + DATA_CNT_C);
        uint cntA = ReadUInt(_proc, _cave + DATA_CNT_A);
        lblStatus.Text = "状态：已附加 · 补丁 " + Sites.Length + "/" + Sites.Length + (player != 0 ? " · 玩家对象已找到" : " · 进入比赛后生效");
        lblCounters.Text = "摔车拦截 " + cntC + " 次 · 攻击强化 " + cntA + " 次";
    }

    void StartDiag()
    {
        if (_diag != null) return;
        _diag = new System.Threading.Thread(DiagLoop);
        _diag.IsBackground = true;
        _diag.Start();
    }

    // 大运：从碰撞对象里找出被撞的车手，交给每帧钩子调用游戏伤害函数
    void TryRunOver(uint p)
    {
        if (ReadInt(_proc, _cave + DATA_KNOCK) != 0) return;
        if ((DateTime.Now - _lastRunCall).TotalMilliseconds < 50) return;
        uint other = ReadUInt(_proc, p + 0x1A0);
        if (other < 0x10000 || other == p) return;
        // 汽车不参与「大运」的撞下车
        if (ReadUInt(_proc, other + 0xC4) == 0x20) return;
        int idx = RacerIndex(other);
        uint cand = 0;
        if (idx >= 0) cand = other;
        else
        {
            uint rider = ReadUInt(_proc, other + 0x1C4);
            if (rider >= 0x10000 && rider != p)
            {
                idx = RacerIndex(rider);
                if (idx >= 0) cand = rider;
            }
        }
        if (cand == 0) return;
        uint police = ReadUInt(_proc, _base + 0x1A69F0);
        if (cand == police) return;
        if (ReadUInt(_proc, cand + 0x2F4) != 0) return;
        if (ReadUInt(_proc, cand + 0x2F0) == 0) return;
        if (idx >= 0 && idx < _runCooldown.Length && (DateTime.Now - _runCooldown[idx]).TotalSeconds < 8) return;
        if (idx >= 0 && idx < _runCooldown.Length) _runCooldown[idx] = DateTime.Now;
        _lastRunCall = DateTime.Now;
        WriteInt(_cave + DATA_KNOCK, (int)cand);
        Log("大运：撞到车手 #" + idx + " 0x" + cand.ToString("X") + "，触发撞下车");
    }

    int RacerIndex(uint obj)
    {
        if (_racerAi > 14)
        {
            // 多车手扩展：名册数组被重定向到 .rrdata（0x63EC44 / 0x635000），逐一查找
            int cnt = _racerAi;
            uint[] arrs = new uint[] { _base + 0x23EC44, _base + 0x235000 };
            for (int a = 0; a < arrs.Length; a++)
                for (int i = 0; i < cnt; i++)
                    if (ReadUInt(_proc, arrs[a] + (uint)i * 4) == obj) return i;
            return -1;
        }
        uint arr = _base + 0x21AF40;
        int n = (int)ReadUInt(_proc, _base + 0x18F1D8);
        if (n < 1 || n > 16) n = 16;
        for (int i = 0; i < n; i++)
            if (ReadUInt(_proc, arr + (uint)i * 4) == obj) return i;
        return -1;
    }

    // 超级拳：记录“玩家刚刚命中了哪个车手”（按对象指针，不受编号上限影响）
    void NotePlayerHit(uint obj)
    {
        if (obj < 0x10000) return;
        if (ReadUInt(_proc, obj + 0xC4) != 4) return;
        _hitAt[obj] = DateTime.Now;
    }

    // 超级拳：把某个车手标记为淘汰（只对最近被玩家命中过的车手生效）
    void MarkDownOut(uint bk)
    {
        if (bk < 0x10000) return;
        if (ReadUInt(_proc, bk + 0xC4) != 4) return;
        if (_elim.Contains(bk)) return;
        DateTime t;
        if (!_hitAt.TryGetValue(bk, out t)) return;
        if ((DateTime.Now - t).TotalSeconds > 6.0) { _hitAt.Remove(bk); return; }
        _elim.Add(bk);
        _hitAt.Remove(bk);
        int h = (int)((bk >> 4) & (uint)ELIM_HASH_MASK);
        WriteInt(_elimTable + (uint)(h * 4), (int)bk);
    }

    // 超级拳：检测被玩家击倒的 AI（状态轮询兜底）
    void ProcessDownOut(uint bk)
    {
        if (ReadUInt(_proc, bk + 0xC4) != 4) return;
        if (!_elim.Contains(bk))
        {
            uint st = ReadUInt(_proc, bk + 0x2F4);
            if (st == 1 || st == 2) MarkDownOut(bk);
            if (!_elim.Contains(bk)) return;
        }
        // 近处完整模拟：清速度和远端推进量；步行态压回摔车态，阻止走回车上。
        // 不再钉坐标，避免与路段指针/节点进度脱节导致进入静默时崩溃。
        uint stNow = ReadUInt(_proc, bk + 0x2F4);
        if (stNow == 2) WriteInt(bk + 0x2F4, 1);
        WriteInt(bk + 0xEC, 0);
        WriteInt(bk + 0x314, 0);
    }

    // 清空淘汰表与命中记录（换比赛 / 关闭超级拳时使用）
    void ClearElimState()
    {
        _hitAt.Clear();
        _elim.Clear();
        if (!_attached || _proc == IntPtr.Zero || _elimTable == 0) return;
        IntPtr w;
        Native.WriteProcessMemory(_proc, (IntPtr)_elimTable, _elimZero, _elimZero.Length, out w);
    }

    // 诊断：扫描游戏内存中所有指向该汽车对象的 dword，用于找出汽车列表基址
    void ScanForPointer(uint target)
    {
        Log("汽车对象 0x" + target.ToString("X") + " 开始扫描引用");
        byte[] buf = new byte[0x10000];
        uint addr = 0x10000;
        int found = 0;
        var mbi = new MEMORY_BASIC_INFORMATION();
        int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
        while (addr < 0x7FFF0000 && found < 40)
        {
            if (Native.VirtualQueryEx(_proc, (IntPtr)addr, out mbi, (IntPtr)mbiSize) == IntPtr.Zero) break;
            uint baseAddr = (uint)mbi.BaseAddress;
            uint size = (uint)mbi.RegionSize;
            if (size == 0) break;
            uint next = baseAddr + size;
            bool readable = mbi.State == Native.MEM_COMMIT &&
                (mbi.Protect == 0x02 || mbi.Protect == 0x04 || mbi.Protect == 0x20 ||
                 mbi.Protect == 0x40 || mbi.Protect == 0x80);
            if (readable)
            {
                uint off = 0;
                while (off < size && found < 40)
                {
                    int len = (int)Math.Min((uint)buf.Length, size - off);
                    IntPtr got;
                    if (!Native.ReadProcessMemory(_proc, (IntPtr)(baseAddr + off), buf, len, out got)) break;
                    for (int i = 0; i + 4 <= len; i += 4)
                    {
                        if (BitConverter.ToUInt32(buf, i) == target)
                        {
                            Log("  引用地址 0x" + (baseAddr + off + (uint)i).ToString("X"));
                            found++;
                            if (found >= 40) break;
                        }
                    }
                    off += (uint)len;
                }
            }
            if (next <= baseAddr) break;
            addr = next;
        }
        Log("汽车对象 0x" + target.ToString("X") + " 扫描结束，共 " + found + " 处引用");
    }

    // 疾风步：按 Tab 起跳（在地面且骑行时给一个向上冲量）
    void JumpNow()
    {
        if (!_attached || _proc == IntPtr.Zero) return;
        uint p = ReadUInt(_proc, _base + OFF_PLAYER_GLOBAL);
        if (p < 0x10000) return;
        if (ReadUInt(_proc, p + 0x2F4) != 0) return;   // 只在骑行状态
        uint h = ReadUInt(_proc, p + 0x20);
        if (h > 0x800) return;                          // 只在地面
        _jumpP = p;
        _jumpVel = 8000;
        _jumpActive = true;
        Log("疾风步：TAB 起跳");
    }

    void StepJump(uint p)
    {
        if (!_jumpActive) return;
        if (p != _jumpP) { _jumpActive = false; return; }
        uint h = ReadUInt(_proc, p + 0x20);
        if (h > 0x8000000) { _jumpActive = false; return; }
        uint add = (uint)_jumpVel;
        WriteInt(p + 0x20, (int)(h + add));
        // 同时抬高玩家车辆对象，避免被车辆碰撞箱的自身高度覆盖
        uint bike = ReadUInt(_proc, _cave + DATA_BIKE);
        if (bike > 0x10000 && ReadUInt(_proc, bike + 0x1C4) == p)
        {
            uint bh = ReadUInt(_proc, bike + 0x20);
            if (bh < 0x1000000) WriteInt(bike + 0x20, (int)(bh + add));
        }
        _jumpVel -= 480;
        if (_jumpVel < -6000) _jumpActive = false;
    }

    static void PutCall(byte[] d, uint siteVa, uint stubVa)
    {
        int fo = FileOff(siteVa);
        d[fo] = 0xE8;
        BitConverter.GetBytes((int)(stubVa - (siteVa + 5))).CopyTo(d, fo + 1);
        d[fo + 5] = 0x90;
    }

    // 按参考修改器：车型常量已经写进启动副本，运行期只做日志
    void WritePlayerBike()
    {
        if (!_attached || _proc == IntPtr.Zero || _playerBike < 0) return;
        if (_racerAi > 14)
        {
            if (!_bikeLogged)
            {
                _bikeLogged = true;
                Log("玩家车辆：车型 " + _playerBike + "（" + BikeName[Array.IndexOf(BikeIdx, _playerBike)] + "，已写入启动副本）");
            }
            return;
        }
        IntPtr ow;
        Native.WriteProcessMemory(_proc, (IntPtr)(_base + 0x2041A0), new byte[] { (byte)_playerBike }, 1, out ow);
        byte color = (byte)_playerBike;
        byte[] tb = ReadBytes(_proc, _base + 0x18E8A8 + (uint)(_playerBike * 5), 1);
        if (tb != null) color = tb[0];
        Native.WriteProcessMemory(_proc, (IntPtr)(_base + 0x2041A4), new byte[] { color }, 1, out ow);
        if (!_bikeLogged)
        {
            _bikeLogged = true;
            Log("玩家车辆：车型 " + _playerBike + "（" + BikeName[Array.IndexOf(BikeIdx, _playerBike)] + "），颜色索引 " + color);
        }
    }

    // 已改为启动副本内完成，运行期不再改写任何游戏对象
    void ForcePlayerBikeField()
    {
    }

    // 路宽：游戏在 0x449E37/0x449E3E 处用 cmp eax, ±0xC8000 限制横向范围（RVA 0x49E37/0x49E3E）；
    // 另外在 0x474CEC（RVA 0x74CEC）处按倍数放大路段的两个边缘坐标（复刻对方修改器的注入代码）。
    void ApplyRoadWidth()
    {
        if (!_attached || _proc == IntPtr.Zero) return;
        int w = trkLanes == null ? 1 : trkLanes.Value;
        if (w < 1) w = 1;
        WriteCodeBytes(_base + 0x49E38, BitConverter.GetBytes(-819200 * w));
        WriteCodeBytes(_base + 0x49E3F, BitConverter.GetBytes(819200 * w));
        ApplyRoadWidthStub(w);
    }

    static readonly byte[] RoadWidthOrig = new byte[] { 0x8B, 0x46, 0x30, 0x8B, 0x3B };

    void ApplyRoadWidthStub(int w)
    {
        // 站点 VA 0x474CEC / 返回 VA 0x474CF1，对应 RVA 0x74CEC / 0x74CF1
        if (w <= 1)
        {
            WriteCodeBytes(_base + 0x74CEC, RoadWidthOrig);
            _roadStubW = 1;
            return;
        }
        if (_roadStub != 0 && _roadStubW == w) return; // 该倍数已注入
        // 每次改倍数都换一个新代码洞，避免游戏线程正在执行旧桩时改写其字节
        IntPtr s = Native.VirtualAllocEx(_proc, IntPtr.Zero, (IntPtr)0x1000,
            Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (s == IntPtr.Zero) { Log("路宽：代码洞分配失败"); return; }
        _roadStub = (uint)s;
        _roadStubW = w;
        // imul eax,[esi+0x2C],w / mov [esi+0x2C],eax
        // imul eax,[esi+0x30],w / mov [esi+0x30],eax
        // mov eax,[esi+0x30] / mov edi,[ebx] / jmp 0x474CF1
        byte[] stub = new byte[] {
            0x6B, 0x46, 0x2C, (byte)w,
            0x89, 0x46, 0x2C,
            0x6B, 0x46, 0x30, (byte)w,
            0x89, 0x46, 0x30,
            0x8B, 0x46, 0x30,
            0x8B, 0x3B,
            0xE9, 0, 0, 0, 0
        };
        BitConverter.GetBytes((_base + 0x74CF1) - (_roadStub + 24)).CopyTo(stub, 20);
        uint op;
        IntPtr ow;
        Native.VirtualProtectEx(_proc, (IntPtr)_roadStub, (IntPtr)stub.Length, Native.PAGE_EXECUTE_READWRITE, out op);
        Native.WriteProcessMemory(_proc, (IntPtr)_roadStub, stub, stub.Length, out ow);
        byte[] jmp = new byte[] { 0xE9, 0, 0, 0, 0 };
        BitConverter.GetBytes(_roadStub - (_base + 0x74CEC + 5)).CopyTo(jmp, 1);
        WriteCodeBytes(_base + 0x74CEC, jmp);
    }

    // 大运：汽车抛飞的高度偏移表（正弦弧线），由游戏线程的每帧桩读取
    void WriteCarFlyTable()
    {
        if (_proc == IntPtr.Zero || _cave == 0) return;
        byte[] t = new byte[CAR_STEPS * 4];
        for (int i = 0; i < CAR_STEPS; i++)
            BitConverter.GetBytes((int)(0x18000 * Math.Sin(Math.PI * i / (CAR_STEPS - 1)))).CopyTo(t, i * 4);
        IntPtr ow;
        Native.WriteProcessMemory(_proc, (IntPtr)(_cave + DATA_CARTAB), t, t.Length, out ow);
    }

    static void SetDword(byte[] b, int off, int val)
    {
        BitConverter.GetBytes(val).CopyTo(b, off);
    }

    static byte[] ParseHex(string s)
    {
        byte[] r = new byte[s.Length / 2];
        for (int i = 0; i < r.Length; i++)
            r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
        return r;
    }

    // 补丁点 VA -> 文件偏移（补丁点全部位于 .text：RVA 0x1000，文件偏移 0x400）
    static int FileOff(uint va)
    {
        return (int)(va - 0x400000u - 0xC00u);
    }

    static void PutU32(byte[] b, int off, uint v)
    {
        b[off] = (byte)v;
        b[off + 1] = (byte)(v >> 8);
        b[off + 2] = (byte)(v >> 16);
        b[off + 3] = (byte)(v >> 24);
    }

    // 按参考修改器的文件补丁方案，生成一个多车手启动副本（已验证与参考 patched16/30/45/150 逐字节一致）
    static byte[] BuildPatchedExe(byte[] orig, int v, int bikeIdx)
    {
        byte[] d = (byte[])orig.Clone();
        for (int i = 0; i < RacerPatchData.HdrOff.Length; i++)
        {
            byte[] bs = ParseHex(RacerPatchData.HdrHex[i]);
            Array.Copy(bs, 0, d, RacerPatchData.HdrOff[i], bs.Length);
        }
        for (int i = 0; i < RacerPatchData.RelHunkOff.Length; i++)
            d[RacerPatchData.RelHunkOff[i]] = RacerPatchData.RelHunkVal[i];
        for (int i = 0; i < RacerPatchData.AbsVa.Length; i++)
        {
            // 4 处玩家车辆档案读取点：选择了车辆时重定向到副本里的常量字节（同参考修改器）
            if (RacerPatchData.AbsOld[i] == 0x6041A4 && RacerPatchData.AbsNew[i] == 0x63473B)
            {
                if (bikeIdx < 0) continue;
                PutU32(d, FileOff(RacerPatchData.AbsVa[i]), 0x63473B);
                continue;
            }
            PutU32(d, FileOff(RacerPatchData.AbsVa[i]), RacerPatchData.AbsNew[i]);
        }
        for (int i = 0; i < RacerPatchData.DynAbsVa.Length; i++)
        {
            uint va = RacerPatchData.DynAbsVa[i];
            uint nv;
            if (va == 0x414A95 || va == 0x414BF6) nv = 0x635000 + 4u * (uint)(v + 1);
            else if (va == 0x416B09 || va == 0x416BB8 || va == 0x416C6B || va == 0x4170B3) nv = 0x635000 + 4u * (uint)v;
            else if (va == 0x443F1B || va == 0x444078 || va == 0x444296 || va == 0x4445D1 || va == 0x4450C6 || va == 0x44A247) nv = 0x63EC44 + 4u * (uint)(v + 1);
            else nv = 0x63EC44 + 4u * (uint)v;
            PutU32(d, FileOff(va), nv);
        }
        for (int i = 0; i < RacerPatchData.RostBaseVa.Length; i++)
            PutU32(d, FileOff(RacerPatchData.RostBaseVa[i]), RacerPatchData.RostBaseNew[i]);
        for (int i = 0; i < RacerPatchData.RawVa.Length; i++)
        {
            uint va = RacerPatchData.RawVa[i];
            // 0x414DFD / 0x414E41 是扩展自带的“玩家换车”调用点：
            // 补丁由 4 字节 call + 原第 5 字节 + 0x414E02/0x414E46 的 0x90 组成，
            // 不选车时必须四处一起跳过，否则会把原指令的最后字节改成 0x90 导致崩溃
            if (bikeIdx < 0 && (va == 0x414DFD || va == 0x414E02 || va == 0x414E41 || va == 0x414E46)) continue;
            byte[] bs = ParseHex(RacerPatchData.RawHex[i]);
            Array.Copy(bs, 0, d, FileOff(va), bs.Length);
        }
        PutU32(d, FileOff(0x41547F), (uint)(v + 1));
        PutU32(d, FileOff(0x44A429), (uint)v);

        int blobOff = 0x1BC000, dataOff = 0x1BC800, need = dataOff + 0x13E00;
        if (d.Length < need) Array.Resize(ref d, need);
        byte[] blob = (byte[])RacerPatchData.Rrmod.Clone();
        SetDword(blob, 0x15E, v + 1);
        SetDword(blob, 0x194, v - 2);
        SetDword(blob, 0x1C1, v - 2);
        SetDword(blob, 0x20A, v - 1);
        SetDword(blob, 0x421, v + 1);
        SetDword(blob, 0x496, v);
        SetDword(blob, 0x4A7, v);
        SetDword(blob, 0x532, v);
        Array.Copy(blob, 0, d, blobOff, blob.Length);
        // 玩家换车：扩展自带的两个小桩里写死了 mov eax,1，档案读取点也指向 0x63473B(=1)。
        // 选了车辆时，把这些常量改成所选车型编号即可（不用新增/覆盖任何调用）。
        if (bikeIdx >= 0)
        {
            blob[0x73B] = (byte)bikeIdx;
            SetDword(blob, 0x784, bikeIdx);
            SetDword(blob, 0x796, bikeIdx);
            Array.Copy(blob, 0, d, blobOff, blob.Length);
        }
        for (int i = 0; i < RacerPatchData.RrOff.Length; i++)
            PutU32(d, dataOff + RacerPatchData.RrOff[i], (uint)RacerPatchData.RrVal[i]);
        return d;
    }

    // 注入式多车手扩展：复刻 RoadRash30thEnhancement 的 .rrmod/.rrdata + 补丁清单
    void ApplyRacerInjection()
    {
        if (!_attached || _proc == IntPtr.Zero || _racerAi <= 14) return;
        int v = _racerAi; // 与对方修改器一致：总参赛人数（含玩家），14 档即原版 16 人
        if (_racerInjected)
        {
            if (_racerInjectedV != v)
                Log("多车手：已注入 " + _racerInjectedV + " 人，改数量需重启游戏");
            return;
        }
        if (_racerFailLogged) return;
        if (_racerBaked) return; // 多车手已写入启动副本，无需运行期注入
        if (!_suspendedLaunch)
        {
            _racerFailLogged = true;
            Log("多车手：运行期注入不可用（进比赛会崩溃），请安装 Steam 启动器后启动游戏");
            return;
        }
        uint delta = _base - 0x400000;
        if ((_base & 0xFFFF) != 0) { _racerFailLogged = true; Log("多车手：模块基址未按 64KB 对齐（0x" + _base.ToString("X") + "），无法注入"); return; }

        // 挂起启动时进程还没执行重定位，绝对地址仍是镜像内原值；此时应写入镜像值，让加载器稍后统一加 delta。
        bool preReloc;
        uint probe = (uint)ReadInt(_proc, _base + (RacerPatchData.AbsVa[0] - 0x400000));
        if (probe == RacerPatchData.AbsOld[0]) preReloc = true;
        else if (probe == RacerPatchData.AbsOld[0] + delta) preReloc = false;
        else
        {
            _racerFailLogged = true;
            Log("多车手：注入前状态异常 0x" + probe.ToString("X") + "（请重启游戏后重试）");
            return;
        }
        uint relDelta = preReloc ? 0u : delta;

        // 运行期注入时游戏已按 16 人建好名册：先备份，稍后迁移到扩展数组
        uint[] oldRoster = new uint[16];
        uint[] oldTables = new uint[16];
        if (!preReloc)
        {
            for (int i = 0; i < 16; i++) oldRoster[i] = (uint)ReadInt(_proc, _base + 0x21AF40 + (uint)i * 4);
            for (int i = 0; i < 16; i++) oldTables[i] = (uint)ReadInt(_proc, _base + 0x21AF00 + (uint)i * 4);
        }

        // 先校验所有绝对地址补丁，避免半途失败留下不一致状态
        for (int i = 0; i < RacerPatchData.AbsVa.Length; i++)
        {
            uint addr = _base + (RacerPatchData.AbsVa[i] - 0x400000);
            if ((uint)ReadInt(_proc, addr) != (RacerPatchData.AbsOld[i] + relDelta))
            {
                _racerFailLogged = true;
                Log("多车手：补丁校验失败 VA=0x" + RacerPatchData.AbsVa[i].ToString("X") + "（请重启游戏后重试）");
                return;
            }
        }
        for (int i = 0; i < RacerPatchData.DynAbsVa.Length; i++)
        {
            uint addr = _base + (RacerPatchData.DynAbsVa[i] - 0x400000);
            if ((uint)ReadInt(_proc, addr) != (RacerPatchData.DynAbsOld[i] + relDelta))
            {
                _racerFailLogged = true;
                Log("多车手：动态补丁校验失败 VA=0x" + RacerPatchData.DynAbsVa[i].ToString("X") + "（请重启游戏后重试）");
                return;
            }
        }
        // 名单基址重定向（参考清单未包含，必须补上，否则比赛开始时崩溃）
        for (int i = 0; i < RacerPatchData.RostBaseVa.Length; i++)
        {
            uint addr = _base + (RacerPatchData.RostBaseVa[i] - 0x400000);
            if ((uint)ReadInt(_proc, addr) != (RacerPatchData.RostBaseOld[i] + relDelta))
            {
                _racerFailLogged = true;
                Log("多车手：名单基址校验失败 VA=0x" + RacerPatchData.RostBaseVa[i].ToString("X") + "（请重启游戏后重试）");
                return;
            }
        }

        // 代码段 0x634000 / 数据段 0x635000 不是 64KB 对齐，而 VirtualAllocEx 会把地址向下取整，
        // 因此把整块搬到独立分配区：代码在起始处，数据固定 +0x1000（保持内部相对布局）。
        // 搬移后所有跨块引用按 shift 修正。
        uint regionSize = 0x603000;
        IntPtr region = Native.VirtualAllocEx(_proc, (IntPtr)(_base + 0x240000), (IntPtr)regionSize,
            Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (region == IntPtr.Zero)
            region = Native.VirtualAllocEx(_proc, IntPtr.Zero, (IntPtr)regionSize,
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (region == IntPtr.Zero) { _racerFailLogged = true; Log("多车手：注入区域分配失败（请重启游戏后重试）"); return; }
        uint codeVa = (uint)region;
        uint dataVa = codeVa + 0x1000;
        int shift = (int)(codeVa - (_base + 0x234000));

        byte[] rrmod = (byte[])RacerPatchData.Rrmod.Clone();
        SetDword(rrmod, 0x15E, v + 1);
        SetDword(rrmod, 0x194, v - 2);
        SetDword(rrmod, 0x1C1, v - 2);
        SetDword(rrmod, 0x20A, v - 1);
        SetDword(rrmod, 0x421, v + 1);
        SetDword(rrmod, 0x496, v);
        SetDword(rrmod, 0x4A7, v);
        SetDword(rrmod, 0x532, v);
        // 玩家换车：扩展自带小桩里的常量改成所选车型（不选车则保持原版 1 并跳过调用补丁）
        if (_playerBike >= 0)
        {
            rrmod[0x73B] = (byte)_playerBike;
            SetDword(rrmod, 0x784, _playerBike);
            SetDword(rrmod, 0x796, _playerBike);
        }
        for (int i = 0; i < RacerPatchData.ExitRelOff.Length; i++)
        {
            int off = RacerPatchData.ExitRelOff[i];
            SetDword(rrmod, off, BitConverter.ToInt32(rrmod, off) - shift);
        }
        // 块内自行计算模块基址/游戏数据的立即数与偏移，整块搬迁后同样需要减去 shift
        for (int i = 0; i < RacerPatchData.ImageRefOff.Length; i++)
        {
            int off = RacerPatchData.ImageRefOff[i];
            SetDword(rrmod, off, BitConverter.ToInt32(rrmod, off) - shift);
        }
        IntPtr ow;
        Native.WriteProcessMemory(_proc, (IntPtr)codeVa, rrmod, rrmod.Length, out ow);
        for (int i = 0; i < RacerPatchData.RrOff.Length; i++)
            WriteInt(dataVa + (uint)RacerPatchData.RrOff[i], RacerPatchData.RrVal[i]);
        // 把游戏已有的 16 人名册/表迁移到扩展数组，避免切换指针后丢失已创建对象
        if (!preReloc)
        {
            for (int i = 0; i < 16; i++)
                WriteInt(dataVa + 0x9C44 + (uint)i * 4, (int)oldRoster[i]);
            for (int i = 0; i < 16; i++)
                WriteInt(dataVa + (uint)i * 4, (int)oldTables[i]);
        }

        // 文件版会忽略这 14 个重定位项；运行期注入时加载器已重定位过，先减回去保持一致
        if (!preReloc && delta != 0)
        {
            uint[] relTargets = new uint[] {
                0x414B3A, 0x415512, 0x43838F, 0x438529, 0x439F17, 0x439FB1,
                0x43AFAE, 0x442E6B, 0x442E8D, 0x44A55F, 0x44A569, 0x44A56E,
                0x458F37, 0x45D8CF
            };
            for (int i = 0; i < relTargets.Length; i++)
                WriteCodeBytes(_base + (relTargets[i] - 0x400000),
                    BitConverter.GetBytes((uint)(ReadInt(_proc, _base + (relTargets[i] - 0x400000)) - (int)delta)));
        }

        for (int i = 0; i < RacerPatchData.AbsVa.Length; i++)
        {
            if (RacerPatchData.AbsOld[i] == 0x6041A4 && RacerPatchData.AbsNew[i] == 0x63473B && _playerBike < 0) continue;
            uint addr = _base + (RacerPatchData.AbsVa[i] - 0x400000);
            uint newv = RacerPatchData.AbsNew[i] + relDelta;
            if (RacerPatchData.AbsNew[i] >= 0x634000 && RacerPatchData.AbsNew[i] < 0xC36B20)
                newv += (uint)shift;
            WriteCodeBytes(addr, BitConverter.GetBytes(newv));
        }
        for (int i = 0; i < RacerPatchData.DynAbsVa.Length; i++)
        {
            uint va = RacerPatchData.DynAbsVa[i];
            uint newVa;
            if (va == 0x414A95 || va == 0x414BF6) newVa = 0x635000 + 4u * (uint)(v + 1);
            else if (va == 0x416B09 || va == 0x416BB8 || va == 0x416C6B || va == 0x4170B3) newVa = 0x635000 + 4u * (uint)v;
            else if (va == 0x443F1B || va == 0x444078 || va == 0x444296 || va == 0x4445D1 || va == 0x4450C6 || va == 0x44A247) newVa = 0x63EC44 + 4u * (uint)(v + 1);
            else newVa = 0x63EC44 + 4u * (uint)v;
            WriteCodeBytes(_base + (va - 0x400000), BitConverter.GetBytes(newVa + relDelta + (uint)shift));
        }
        for (int i = 0; i < RacerPatchData.RostBaseVa.Length; i++)
        {
            uint addr = _base + (RacerPatchData.RostBaseVa[i] - 0x400000);
            uint newv = RacerPatchData.RostBaseNew[i] + relDelta + (uint)shift;
            WriteCodeBytes(addr, BitConverter.GetBytes(newv));
        }
        for (int i = 0; i < RacerPatchData.RawVa.Length; i++)
        {
            uint va = RacerPatchData.RawVa[i];
            if (_playerBike < 0 && (va == 0x414DFD || va == 0x414E02 || va == 0x414E41 || va == 0x414E46)) continue;
            WriteCodeBytes(_base + (va - 0x400000), ParseHex(RacerPatchData.RawHex[i]));
        }
        // .text 内跳入代码块的 rel32 按 shift 修正（上面的 raw 补丁写入的是原布局值）
        for (int i = 0; i < RacerPatchData.RawRelVa.Length; i++)
        {
            uint rva = RacerPatchData.RawRelVa[i];
            if (_playerBike < 0 && (rva == 0x414DFE || rva == 0x414E42)) continue;
            WriteCodeBytes(_base + (rva - 0x400000),
                BitConverter.GetBytes(RacerPatchData.RawRelVal[i] + shift));
        }
        WriteCodeBytes(_base + 0x1547F, BitConverter.GetBytes((uint)(v + 1)));
        WriteCodeBytes(_base + 0x4A429, BitConverter.GetBytes((uint)v));

        uint oldProt;
        Native.VirtualProtectEx(_proc, (IntPtr)codeVa, (IntPtr)RacerPatchData.RrmodSize, Native.PAGE_EXECUTE_READ, out oldProt);
        Native.VirtualProtectEx(_proc, (IntPtr)dataVa, (IntPtr)RacerPatchData.RrdataSize, Native.PAGE_READWRITE, out oldProt);
        _racerInjected = true;
        _racerInjectedV = v;
        Log("多车手：代码块 0x" + codeVa.ToString("X") + "（shift 0x" + shift.ToString("X") +
            (preReloc ? "，挂起预注入" : "，运行中注入") + "）");
        Log("多车手：注入完成，总车手数 " + v + "（AI " + (v - 1) + "），需开始新一局");
    }

    // 旧版逐路段缩放（保留供参考，不再调用）
    static readonly int[] LaneFields = new int[] { 0xD8, 0xDC, 0xE0, 0xE4, 0xE8, 0xEC, 0x14C, 0x150, 0x154, 0x158, 0x15C, 0x160 };

    void RestoreLane()
    {
        if (_proc == IntPtr.Zero) { _laneBackup.Clear(); return; }
        foreach (var kv in _laneBackup)
        {
            uint sec = kv.Key;
            if (sec < 0x10000) continue;
            int[] orig = kv.Value;
            for (int i = 0; i < LaneFields.Length; i++)
                WriteInt(sec + (uint)LaneFields[i], orig[i]);
        }
        _laneBackup.Clear();
    }

    void StepLaneScale(uint p)
    {
        if (!_attached || _proc == IntPtr.Zero || _laneMult <= 1) return;
        if ((DateTime.Now - _lastLaneScan).TotalMilliseconds < 500) return;
        _lastLaneScan = DateTime.Now;
        if (p != _lanePlayer)
        {
            // 新的一局：旧路段备份不再恢复，直接丢弃
            _laneBackup.Clear();
            _lanePlayer = p;
        }
        uint sec = ReadUInt(_proc, p + 0x140);
        if (sec < 0x10000) return;
        var visited = new System.Collections.Generic.HashSet<uint>();
        int added = 0;
        for (int n = 0; n < 2048 && sec >= 0x10000 && visited.Add(sec); n++)
        {
            if (!_laneBackup.ContainsKey(sec))
            {
                int[] orig = new int[LaneFields.Length];
                bool ok = true;
                for (int i = 0; i < LaneFields.Length; i++)
                {
                    orig[i] = ReadInt(_proc, sec + (uint)LaneFields[i]);
                    int a = Math.Abs(orig[i]);
                    if (a == 0) continue;
                    if (a > 0x4000) { ok = false; break; }
                }
                if (ok)
                {
                    _laneBackup[sec] = orig;
                    for (int i = 0; i < LaneFields.Length; i++)
                        WriteInt(sec + (uint)LaneFields[i], orig[i] * _laneMult);
                    added++;
                }
            }
            uint next = ReadUInt(_proc, sec + 0x0C);
            if (next == sec || next < 0x10000) break;
            sec = next;
        }
        if (added > 0)
            Log("车道倍数：新增缩放 " + added + " 个路段，共 " + _laneBackup.Count + " 个（×" + _laneMult + "）");
    }

    string Snapshot(uint p)
    {
        // 只读，不写游戏数据
        uint st = ReadUInt(_proc, p + 0x2F4);
        uint spd = ReadUInt(_proc, p + 0xEC);
        uint c4 = ReadUInt(_proc, p + 0xC4);
        uint c1c4 = ReadUInt(_proc, p + 0x1C4);
        uint c1a0 = ReadUInt(_proc, p + 0x1A0);
        uint b244 = ReadUInt(_proc, p + 0x244);
        uint anim = ReadUInt(_proc, p + 0x80) & 0xFF;
        return string.Format("state={0} speed={1}(0x{1:X}) c4={2} 1c4=0x{3:X} 1a0=0x{4:X} 244={5} anim={6}",
            st, spd, c4, c1c4, c1a0, b244, anim);
    }

    void DiagLoop()
    {
        while (true)
        {
            System.Threading.Thread.Sleep(15);
            try
            {
                if (!_attached || _proc == IntPtr.Zero) continue;
                uint p = ReadUInt(_proc, _base + OFF_PLAYER_GLOBAL);
                if (p < 0x10000)
                {
                    if (_lastPlayer != 0)
                    {
                        Log("诊断：玩家对象指针丢失");
                        _lastPlayer = 0;
                        _lastHitSeen = 0;
                        WriteInt(_cave + DATA_TGT, 0);
                        ClearElimState();
                    }
                    // 关键：清掉缓存，避免继续往已释放的旧对象写数据
                    if (_lastCache != 0)
                    {
                        WriteInt(_cave + DATA_CACHE, 0);
                        _lastCache = 0;
                    }
                    // 下一局需要重新挂车辆档案
                    _bikeForcedPlayer = 0;
                    continue;
                }
                if (p != _lastPlayer)
                {
                    Log("诊断：玩家对象 0x" + p.ToString("X"));
                    _lastPlayer = p;
                    _lastState = 0xFFFFFFFF;
                    _lastHitSeen = 0;
                    WriteInt(_cave + DATA_TGT, 0);
                    ClearElimState();
                    _laneBackup.Clear();
                    _lanePlayer = 0;
                }
                if (p != _lastCache)
                {
                    WriteInt(_cave + DATA_CACHE, (int)p);
                    _lastCache = p;
                    Log("已缓存玩家对象 0x" + p.ToString("X") + "（摔车拦截以此为准）");
                }
                // 超级拳：伤害钩子写入的“最近玩家命中目标”一旦变化，就记下对应车手的命中时间
                {
                    uint tgtNow = ReadUInt(_proc, _cave + DATA_TGT);
                    if (tgtNow > 0x10000 && tgtNow != _lastHitSeen)
                    {
                        NotePlayerHit(tgtNow);
                        _lastHitSeen = tgtNow;
                    }
                }
                // 撞击检测：疾风步锁横向 + 大运撞车手
                bool hit = false;
                int lat = 0;
                if (ReadInt(_proc, _cave + DATA_GLOCK) > 0)
                {
                    lat = ReadInt(_proc, _cave + DATA_GLAT);
                    WriteInt(_cave + DATA_GLOCK, 0);
                    hit = true;
                }
                else if (ReadInt(_proc, _cave + DATA_GHOST) != 0)
                {
                    WriteInt(_cave + DATA_GHOST, 0);
                    lat = ReadInt(_proc, p + 0x28);
                    hit = true;
                }
                if (hit && (DateTime.Now - _lastHitLog).TotalSeconds >= 1)
                {
                    _lastHitLog = DateTime.Now;
                    uint o = ReadUInt(_proc, p + 0x1A0);
                    uint oc4 = o >= 0x10000 ? ReadUInt(_proc, o + 0xC4) : 0;
                    Log("撞击标记：对象=0x" + o.ToString("X") + " c4=0x" + oc4.ToString("X") + " 骑手表=" + RacerIndex(o));
                }
                if (hit && _runOver) TryRunOver(p);
                StepJump(p);
                if (_regenMult > 1)
                {
                    uint rider = ReadUInt(_proc, p + 0x2FC);
                    if (rider > 0x10000)
                    {
                        uint meter = ReadUInt(_proc, rider + 0x1E0);
                        if (meter > 0x10000)
                        {
                            // 0x38 是当前血量上限，0x3C 是当前血量；
                            // 游戏本身每帧把 0x3C 往 0x38 恢复，倍数只加速这个恢复
                            uint cap = ReadUInt(_proc, meter + 0x38);
                            uint cur = ReadUInt(_proc, meter + 0x3C);
                            if (cap >= 100 && cap <= 0x100000 && cur < cap)
                            {
                                uint nv = cur + (uint)(_regenMult - 1);
                                if (nv > cap) nv = cap;
                                WriteInt(meter + 0x3C, (int)nv);
                            }
                        }
                    }
                }
                if (_pinCond)
                {
                    // biker+0x2EC = 车况满值，biker+0x2F0 = 当前车况（撞击时扣减，减到 0 打住）
                    uint bikeMax = ReadUInt(_proc, p + 0x2EC);
                    if (bikeMax > 0 && bikeMax <= 0x100000)
                    {
                        uint bcond = ReadUInt(_proc, p + 0x2F0);
                        if (bcond < bikeMax)
                        {
                            WriteInt(p + 0x2F0, (int)bikeMax);
                            if ((DateTime.Now - _lastCondLog).TotalSeconds >= 1)
                            {
                                _lastCondLog = DateTime.Now;
                                Log("车况：0x2F0 " + bcond + " -> " + bikeMax);
                            }
                        }
                    }
                    uint rider = ReadUInt(_proc, p + 0x2FC);
                    if (rider > 0x10000)
                    {
                        uint meter = ReadUInt(_proc, rider + 0x1E0);
                        if (meter > 0x10000)
                        {
                            // 0x34 = 车况满值，0x38 = 车况（也是玩家血量回升的上限）
                            uint max = ReadUInt(_proc, meter + 0x34);
                            if (max >= 100 && max <= 0x100000)
                            {
                                uint cond = ReadUInt(_proc, meter + 0x38);
                                if (cond != max)
                                {
                                    WriteInt(meter + 0x38, (int)max);
                                    if ((DateTime.Now - _lastCondLog).TotalSeconds >= 1)
                                    {
                                        _lastCondLog = DateTime.Now;
                                        uint chk = ReadUInt(_proc, meter + 0x38);
                                        Log("血量上限：0x38 " + cond + " -> " + max + "（写后=" + chk + "）");
                                    }
                                }
                            }
                        }
                    }
                }
                if (_autoWeapon)
                {
                    uint rider = ReadUInt(_proc, p + 0x2FC);
                    if (rider > 0x10000)
                    {
                        // rider+0x1C8 = 手里的武器：0 空手 / 1 棍棒 / 2 鞭子
                        uint held = ReadUInt(_proc, rider + 0x1C8);
                        if (held != (uint)_weaponType)
                        {
                            WriteInt(rider + 0x1C8, _weaponType);
                            Log("武器：手里不是" + (_weaponType == 1 ? "棍棒" : "鞭子") +
                                "（" + held + "），已自动切换");
                        }
                    }
                }
                if (_downOut)
                {
                    // 按对象指针持久记录：一旦被揍下车就永久压制，物体重建也照样生效
                    if (_racerAi > 14)
                    {
                        // 多车手扩展：名册被重定向到 .rrdata 的两个扩展数组，整块读取减少系统调用
                        uint[] arrs = new uint[] { _base + 0x23EC44, _base + 0x235000 };
                        HashSet<uint> seen = new HashSet<uint>();
                        int cnt = _racerAi;
                        for (int a2 = 0; a2 < arrs.Length; a2++)
                        {
                            byte[] raw = ReadBytes(_proc, arrs[a2], cnt * 4);
                            if (raw == null) continue;
                            for (int i = 0; i < cnt; i++)
                            {
                                uint bk = BitConverter.ToUInt32(raw, i * 4);
                                if (bk < 0x10000 || bk == p) continue;
                                if (!seen.Add(bk)) continue;
                                if (!_elim.Contains(bk) && !_hitAt.ContainsKey(bk)) continue;
                                ProcessDownOut(bk);
                            }
                        }
                    }
                    else
                    {
                        uint arrB = _base + 0x21AF40;
                        int cntB = (int)ReadUInt(_proc, _base + 0x18F1D8);
                        if (cntB < 1 || cntB > 16) cntB = 16;
                        for (int i = 1; i < cntB; i++)
                        {
                            uint bk = ReadUInt(_proc, arrB + (uint)i * 4);
                            if (bk < 0x10000 || bk == p) continue;
                            if (!_elim.Contains(bk) && !_hitAt.ContainsKey(bk)) continue;
                            ProcessDownOut(bk);
                        }
                    }
                }
                if (_nitroFreeze)
                {
                    uint nc = ReadUInt(_proc, _base + 0x190DC4);
                    if (nc <= 0x10000)
                    {
                        if (p != _nitroPlayer) { _nitroPlayer = p; _nitroLock = nc; }
                        else if (nc > _nitroLock) _nitroLock = nc;
                        else if (nc < _nitroLock) WriteInt(_base + 0x190DC4, (int)_nitroLock);
                    }
                }
                // 氮气无冷却：提高再次喷射的门槛为 0；未处于喷射状态时把充能补满，
                // 保证每次按键都能获得完整时长的喷射，而不是一帧就结束。
                if (_nitroNoCd && p >= 0x10000)
                {
                    if (ReadInt(_proc, _base + 0x190DC8) != 0)
                        WriteInt(_base + 0x190DC8, 0);
                    if ((ReadUInt(_proc, p + 0xC0) & 0x20) == 0)
                    {
                        uint mx = ReadUInt(_proc, _base + 0x190DC0);
                        if (mx > 0 && mx <= 0x1000)
                        {
                            int want = (int)(mx << 8);
                            if (ReadInt(_proc, _base + 0x2187DC) != want)
                                WriteInt(_base + 0x2187DC, want);
                        }
                    }
                }
                string snap = Snapshot(p);
                uint st = ReadUInt(_proc, p + 0x2F4);
                uint spd = ReadUInt(_proc, p + 0xEC);
                _ring3 = _ring2; _ring2 = _ring1; _ring1 = snap;
                if (st != _lastState)
                {
                    Log("诊断：摔车状态 " + (_lastState == 0xFFFFFFFF ? "?" : _lastState.ToString()) + " -> " + st + " | " + snap);
                    Log("      前两帧: " + _ring2 + " || " + _ring3);
                    _lastState = st;
                }
                if ((spd == 0 && _prevSpeed != 0) || (spd > 0x1b58 && _prevSpeed <= 0x1b58))
                    Log("诊断：速度突变 -> " + snap);
                _prevSpeed = spd;

                uint c = ReadUInt(_proc, _cave + DATA_CNT_C);
                uint a = ReadUInt(_proc, _cave + DATA_CNT_A);
                if (c != _lastCntC) { Log("诊断：摔车拦截计数 = " + c); _lastCntC = c; }
                if (a != _lastCntA)
                {
                    _lastCntA = a;
                    _lastPlayerAttack = DateTime.Now;
                    uint tgtB = ReadUInt(_proc, _cave + DATA_TGT);
                    if (tgtB > 0x10000) NotePlayerHit(tgtB);
                    Log("诊断：攻击强化计数 = " + a + "（目标 0x" + tgtB.ToString("X") + "）");
                }

                uint nf = ReadUInt(_proc, _cave + DATA_NF);
                uint mt = ReadUInt(_proc, _cave + DATA_MULT);
                if (nf != _lastNf || mt != _lastMt)
                {
                    Log("诊断：补丁参数 永不摔车=" + nf + " 倍数=" + mt);
                    _lastNf = nf; _lastMt = mt;
                }
                uint p1 = ReadUInt(_proc, _cave + DATA_P1), o1 = ReadUInt(_proc, _cave + DATA_O1);
                uint p2 = ReadUInt(_proc, _cave + DATA_P2), o2 = ReadUInt(_proc, _cave + DATA_O2);
                uint p3 = ReadUInt(_proc, _cave + DATA_P3), o3 = ReadUInt(_proc, _cave + DATA_O3);
                uint o4 = ReadUInt(_proc, _cave + DATA_O4);
                if (p1 != _lastP1 || p2 != _lastP2 || p3 != _lastP3)
                {
                    if (_downOut)
                    {
                        // 摔车钩子触发时直接判定：受害者就是最近被玩家命中的车手才淘汰
                        if (p1 != _lastP1) MarkDownOut(o1);
                        if (p2 != _lastP2) MarkDownOut(o2);
                        if (p3 != _lastP3) MarkDownOut(o3);
                    }
                    Log("诊断：钩子调用次数 A(摔车A)=" + p1 + " B(摔车B)=" + p2 + " C(撞击摔车)=" + p3 + " | 最近对象 0x" + o1.ToString("X") + " 0x" + o2.ToString("X") + " 0x" + o3.ToString("X"));
                    _lastP1 = p1; _lastP2 = p2; _lastP3 = p3;
                }
                if (o1 == p && !_seen1) { Log("诊断：钩子A(摔车A) 收到过玩家对象 0x" + p.ToString("X")); _seen1 = true; }
                if (o2 == p && !_seen2) { Log("诊断：钩子B(摔车B) 收到过玩家对象 0x" + p.ToString("X")); _seen2 = true; }
                if (o3 == p && !_seen3) { Log("诊断：钩子C(撞击摔车) 收到过玩家对象 0x" + p.ToString("X")); _seen3 = true; }
                if (o4 == p && !_seen4) { Log("诊断：每帧状态钩子 收到过玩家对象 0x" + p.ToString("X")); _seen4 = true; }
            }
            catch { }
        }
    }

    void SummonCop()
    {
        if (!_attached || _proc == IntPtr.Zero)
        {
            if (Visible) MessageBox.Show(this, "请先附加到游戏。", "提示");
            return;
        }
        uint p = ReadUInt(_proc, _base + OFF_PLAYER_GLOBAL);
        if (p < 0x10000) { Log("召唤警察：还没进入比赛"); return; }
        uint node = ReadUInt(_proc, p + 0x2C);
        if (node < 0x10000) { Log("召唤警察：玩家路线节点无效，请在骑行中再试"); return; }

        // 游戏自己用的生成参数（正常抓人事件里也是这三个）
        uint posOff = ReadUInt(_proc, _base + 0x1C53CB);
        byte bikeIdx = 0, arg3 = 0;
        byte[] t1 = ReadBytes(_proc, _base + 0x1C53CF, 1); if (t1 != null) bikeIdx = t1[0];
        byte[] t2 = ReadBytes(_proc, _base + 0x1C53CA, 1); if (t2 != null) arg3 = t2[0];

        IntPtr mem = Native.VirtualAllocEx(_proc, IntPtr.Zero, (IntPtr)0x100,
            Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
        if (mem == IntPtr.Zero) { Log("召唤警察：分配内存失败"); return; }
        uint code = (uint)mem.ToInt64();

        var b = new System.Collections.Generic.List<byte>();
        // mov eax,[玩家全局指针]
        b.Add(0xA1); b.AddRange(BitConverter.GetBytes(_base + OFF_PLAYER_GLOBAL));
        // mov ecx,[eax+0x2c]（玩家路线节点）
        b.AddRange(new byte[] { 0x8B, 0x48, 0x2C });
        // mov edx, 位置偏移
        b.Add(0xBA); b.AddRange(BitConverter.GetBytes(posOff));
        // call 0x405D8F（定位到前方路线节点）
        int callAt = b.Count;
        b.Add(0xE8); b.AddRange(new byte[4]);
        // mov ecx,eax
        b.AddRange(new byte[] { 0x89, 0xC1 });
        // mov dl, 摩托索引
        b.Add(0xB2); b.Add(bikeIdx);
        // push 类型
        b.Add(0x68); b.AddRange(BitConverter.GetBytes((uint)arg3));
        // mov eax, 0x401456（生成警察）
        b.Add(0xB8); b.AddRange(BitConverter.GetBytes(_base + 0x1456));
        // call eax
        b.AddRange(new byte[] { 0xFF, 0xD0 });
        b.Add(0xC3);

        byte[] stub = b.ToArray();
        int rel = (int)((_base + 0x5D8F) - (code + (uint)(callAt + 5)));
        BitConverter.GetBytes(rel).CopyTo(stub, callAt + 1);

        IntPtr wr;
        Native.WriteProcessMemory(_proc, mem, stub, stub.Length, out wr);
        Log("召唤警察：参数 位置偏移=" + posOff + " 摩托索引=" + bikeIdx + " 类型=" + arg3);

        IntPtr tid;
        IntPtr th = Native.CreateRemoteThread(_proc, IntPtr.Zero, IntPtr.Zero, mem, IntPtr.Zero, 0, out tid);
        if (th == IntPtr.Zero)
        {
            Log("召唤警察：创建线程失败（" + Marshal.GetLastWin32Error() + "）");
            Native.VirtualFreeEx(_proc, mem, IntPtr.Zero, Native.MEM_RELEASE);
            return;
        }
        Native.WaitForSingleObject(th, 5000);
        Native.CloseHandle(th);
        Native.VirtualFreeEx(_proc, mem, IntPtr.Zero, Native.MEM_RELEASE);

        uint cop = ReadUInt(_proc, _base + 0x1A69F0);
        if (cop != 0)
            Log("召唤警察：成功，警察对象 0x" + cop.ToString("X") +
                " 位置=" + ReadUInt(_proc, cop + 0x1C) + " 玩家位置=" + ReadUInt(_proc, p + 0x1C));
        else
            Log("召唤警察：未生成（当前比赛状态不允许）");
    }

    [STAThread]
    static void Main(string[] args)
    {
        // 被安装成 RoadRash95.exe 时进入启动器模式（由 Steam/双击触发）
        string self = Application.ExecutablePath;
        string sdir = Path.GetDirectoryName(self);
        if (string.Equals(Path.GetFileName(self), "RoadRash95.exe", StringComparison.OrdinalIgnoreCase)
            && File.Exists(Path.Combine(sdir, "RoadRash95_orig.exe")))
        {
            RunAutolaunch(sdir);
            return;
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new TrainerForm());
    }

    static void RunAutolaunch(string dir)
    {
        try
        {
            int racers, bike;
            ReadCfg(out racers, out bike);
            string orig = Path.Combine(dir, "RoadRash95_orig.exe");
            string exe = orig;
            SLog("启动器：车手 " + racers + "，车辆 " + bike);
            if (racers > 14)
            {
                byte[] o = File.ReadAllBytes(orig);
                if (o.Length == 0x1BBF80 && o[0x12E] == 0x08)
                {
                    byte[] p = BuildPatchedExe(o, racers, bike);
                    string run = Path.Combine(dir, "RoadRash95_run.exe");
                    try { File.Delete(run); } catch { }
                    File.WriteAllBytes(run, p);
                    exe = run;
                    SLog("启动器：已生成补丁副本（" + racers + " 人），原文件未改动");
                }
                else SLog("启动器：原文件版本不匹配，按原版启动");
            }
            Native.STARTUPINFO si = new Native.STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(Native.STARTUPINFO));
            Native.PROCESS_INFORMATION pi;
            if (!Native.CreateProcessW(exe, null, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, dir, ref si, out pi))
            {
                SLog("启动器：启动失败 错误码 " + Marshal.GetLastWin32Error());
                return;
            }
            Native.CloseHandle(pi.hThread);
            Native.CloseHandle(pi.hProcess);
            SLog("启动器：已启动 PID=" + pi.dwProcessId);
        }
        catch (Exception ex)
        {
            SLog("启动器：异常 " + ex.Message);
        }
    }

    // 同时匹配原版、备份原版和补丁副本进程名
    static Process[] FindGameProcesses()
    {
        var list = new List<Process>();
        list.AddRange(Process.GetProcessesByName("RoadRash95"));
        list.AddRange(Process.GetProcessesByName("RoadRash95_run"));
        list.AddRange(Process.GetProcessesByName("RoadRash95_orig"));
        return list.ToArray();
    }
}
