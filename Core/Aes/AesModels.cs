namespace RSA_Playfair_NT101.Core;

/// <summary>Vết dẫn xuất của một từ 4-byte (<c>w[i]</c>) trong quá trình mở rộng khoá AES.</summary>
public sealed record AesWordTrace(int WordIndex, uint Word, string OperationNote)
{
    public string WordLabel => $"w[{WordIndex}]";
    public string WordHex => Word.ToString("X8");
}

/// <summary>Một khoá vòng 128-bit (16 byte, gồm 4 cột 4-byte) của AES.</summary>
public sealed record AesRoundKeyInfo(
    int Round,
    byte[] KeyBytes,
    IReadOnlyList<AesWordTrace> Words)
{
    public string RoundLabel => $"Vòng {Round}";
    public string KeyHex => Convert.ToHexString(KeyBytes);
    public string WordsSummary => string.Join("  ", Words.Select(w => $"{w.WordLabel}={w.WordHex}"));

    /// <summary>
    /// Trả về 16 chuỗi hex xếp theo thứ tự hiển thị lưới 4×4 (hàng trước, cột sau),
    /// đọc từ mảng lưu theo cột (column-major) của chuẩn AES.
    /// </summary>
    public IReadOnlyList<string> ToRowMajorGridHex() => AesCipher.ToRowMajorGridHex(KeyBytes);
}

/// <summary>Kết quả mở rộng khoá AES-128 / 192 / 256 thành đầy đủ <c>Nr + 1</c> khoá vòng.</summary>
public sealed record AesKeyScheduleResult(
    int KeySizeBits,
    int Nk,
    int Nr,
    byte[] RawKey,
    IReadOnlyList<AesRoundKeyInfo> RoundKeys)
{
    public string RawKeyHex => Convert.ToHexString(RawKey);
}

/// <summary>
/// Vết biến đổi ma trận trạng thái <c>State 4×4</c> của một vòng AES.
/// </summary>
/// <remarks>
/// <para>
/// Ở chiều mã hoá: vòng 0 chỉ thực hiện <c>AddRoundKey</c>; vòng <c>1..Nr−1</c> thực hiện
/// <c>SubBytes → ShiftRows → MixColumns → AddRoundKey</c>; vòng cuối <c>Nr</c> bỏ
/// <c>MixColumns</c>.
/// </para>
/// <para>
/// Ở chiều giải mã: vòng 0 chỉ thực hiện <c>AddRoundKey</c> với <c>K_Nr</c>; vòng
/// <c>1..Nr−1</c> thực hiện <c>InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns</c>;
/// vòng cuối <c>Nr</c> bỏ <c>InvMixColumns</c>.
/// </para>
/// </remarks>
public sealed record AesRoundTrace(
    int Round,
    bool IsDecrypt,
    int RoundKeyIndex,
    byte[] StartState,
    byte[]? Step1State,
    string? Step1Name,
    byte[]? Step2State,
    string? Step2Name,
    byte[]? Step3State,
    string? Step3Name,
    byte[] RoundKey,
    byte[] EndState)
{
    public string RoundLabel => Round == 0 ? "Vòng 0 (đầu)" : $"Vòng {Round}";
    public string RoundKeyLabel => $"K{RoundKeyIndex}";
    public string StartHex => Convert.ToHexString(StartState);
    public string Step1Hex => Step1State is null ? "—" : Convert.ToHexString(Step1State);
    public string Step2Hex => Step2State is null ? "—" : Convert.ToHexString(Step2State);
    public string Step3Hex => Step3State is null ? "—" : Convert.ToHexString(Step3State);
    public string RoundKeyHex => Convert.ToHexString(RoundKey);
    public string EndHex => Convert.ToHexString(EndState);
}

/// <summary>Vết đầy đủ của một khối 128-bit qua toàn bộ các vòng AES.</summary>
public sealed record AesBlockTrace(
    int BlockIndex,
    byte[] InputBytes,
    string InputPreview,
    bool HasPadding,
    byte[] OutputBytes,
    IReadOnlyList<AesRoundTrace> Rounds)
{
    public string InputHex => Convert.ToHexString(InputBytes);
    public string OutputHex => Convert.ToHexString(OutputBytes);
}

/// <summary>Kết quả một lần mã hoá hoặc giải mã văn bản bằng AES (ECB + PKCS#7).</summary>
public sealed record AesOperationResult(
    int KeySizeBits,
    byte[] InputBytes,
    byte[] PaddedOrRawBlocks,
    byte[] OutputBytes,
    string OutputText,
    IReadOnlyList<AesBlockTrace> Blocks,
    int TotalBlockCount,
    bool TracesTruncated,
    IReadOnlyList<string> Warnings)
{
    public string WarningText => string.Join(Environment.NewLine, Warnings);
}
