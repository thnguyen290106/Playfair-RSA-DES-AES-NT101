namespace RSA_Playfair_NT101.Core;

/// <summary>Vết sinh khoá con tại một vòng (1..16) của DES.</summary>
public sealed record DesSubkeyTrace(
    int Round,
    int ShiftBits,
    uint C28,
    uint D28,
    ulong Subkey48)
{
    public string RoundLabel => $"K{Round}";
    public string C28Hex => C28.ToString("X7");
    public string D28Hex => D28.ToString("X7");
    public string SubkeyHex => Subkey48.ToString("X12");
    public string SubkeyGroupedBits => DesTables.FormatBitsGrouped(Subkey48, 48, 6);
}

/// <summary>Toàn bộ lịch sinh 16 khoá con DES từ khoá 64-bit đầu vào.</summary>
public sealed record DesKeyScheduleResult(
    byte[] RawKey,
    ulong Key64,
    ulong Permuted56,
    uint C0,
    uint D0,
    IReadOnlyList<int> DroppedParityBits,
    IReadOnlyList<DesSubkeyTrace> Subkeys,
    bool IsWeakKey)
{
    public string RawKeyHex => Convert.ToHexString(RawKey);
    public string Permuted56Hex => Permuted56.ToString("X14");
    public string C0Hex => C0.ToString("X7");
    public string D0Hex => D0.ToString("X7");
    public string ParitySummary => string.Join(", ", DroppedParityBits.Select((bit, idx) => $"b{(idx + 1) * 8}={bit}"));
}

/// <summary>Kết quả tra một hộp S-box (S₁..S₈) trong hàm Feistel f của DES.</summary>
public sealed record DesSBoxStep(
    int BoxNumber,
    byte Input6Bit,
    int Row,
    int Column,
    byte Output4Bit)
{
    public string BoxLabel => $"S{BoxNumber}";
    public string InputBits => Convert.ToString(Input6Bit, 2).PadLeft(6, '0');
    public string RowBits => Convert.ToString(Row, 2).PadLeft(2, '0');
    public string ColumnBits => Convert.ToString(Column, 2).PadLeft(4, '0');
    public string OutputBits => Convert.ToString(Output4Bit, 2).PadLeft(4, '0');
    public string LookupSummary => $"Dòng {Row} ({RowBits}), cột {Column} ({ColumnBits}) → {Output4Bit} ({OutputBits})";
}

/// <summary>Vết đầy đủ của một vòng Feistel (1..16) trong DES.</summary>
public sealed record DesRoundTrace(
    int Round,
    int SubkeyNumber,
    ulong Subkey48,
    uint LeftIn,
    uint RightIn,
    ulong ExpandedRight48,
    ulong Xored48,
    IReadOnlyList<DesSBoxStep> SBoxSteps,
    uint SBoxOut32,
    uint FunctionOut32,
    uint LeftOut,
    uint RightOut)
{
    public string SubkeyLabel => $"K{SubkeyNumber}";
    public string SubkeyHex => Subkey48.ToString("X12");
    public string LeftInHex => LeftIn.ToString("X8");
    public string RightInHex => RightIn.ToString("X8");
    public string ExpandedRightBits => DesTables.FormatBitsGrouped(ExpandedRight48, 48, 6);
    public string SubkeyBits => DesTables.FormatBitsGrouped(Subkey48, 48, 6);
    public string XoredBits => DesTables.FormatBitsGrouped(Xored48, 48, 6);
    public string SBoxOutHex => SBoxOut32.ToString("X8");
    public string FunctionOutHex => FunctionOut32.ToString("X8");
    public string LeftOutHex => LeftOut.ToString("X8");
    public string RightOutHex => RightOut.ToString("X8");
}

/// <summary>Vết biến đổi đầy đủ của một khối 64-bit qua IP, 16 vòng Feistel và IP⁻¹.</summary>
public sealed record DesBlockTrace(
    int BlockIndex,
    byte[] InputBytes,
    string InputPreview,
    bool HasPadding,
    ulong Input64,
    ulong AfterIp64,
    uint L0,
    uint R0,
    IReadOnlyList<DesRoundTrace> Rounds,
    ulong PreOutput64,
    ulong Output64)
{
    public string InputHex => Input64.ToString("X16");
    public string AfterIpHex => AfterIp64.ToString("X16");
    public string L0Hex => L0.ToString("X8");
    public string R0Hex => R0.ToString("X8");
    public string PreOutputHex => PreOutput64.ToString("X16");
    public string OutputHex => Output64.ToString("X16");
}

/// <summary>Kết quả một lần mã hoá hoặc giải mã văn bản bằng DES (ECB + PKCS#7).</summary>
public sealed record DesOperationResult(
    byte[] InputBytes,
    byte[] PaddedOrRawBlocks,
    byte[] OutputBytes,
    string OutputText,
    IReadOnlyList<DesBlockTrace> Blocks,
    int TotalBlockCount,
    bool TracesTruncated,
    IReadOnlyList<string> Warnings)
{
    public string WarningText => string.Join(Environment.NewLine, Warnings);
}
