using System.Buffers.Binary;
using System.Text;

namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Mã hoá và giải mã DES thuần (khối 64 bit, khoá 64 bit / 56 bit hiệu dụng, 16 vòng Feistel)
/// kèm vết chi tiết từng vòng và từng hộp S-box.
/// </summary>
/// <remarks>
/// Văn bản nhiều khối được xử lý theo chế độ khối độc lập (ECB) kết hợp đệm PKCS#7.
/// Nhược điểm cố hữu của ECB (hai khối bản rõ giống nhau luôn sinh ra hai khối bản mã
/// giống nhau) và giới hạn độ dài khoá 56 bit của DES được phát hiện và báo thẳng qua
/// danh sách cảnh báo trong <see cref="DesOperationResult"/>.
/// </remarks>
public static class DesCipher
{
    /// <summary>Kích thước mỗi khối dữ liệu DES tính bằng byte (64 bit).</summary>
    public const int BlockBytes = 8;

    /// <summary>Kích thước khoá DES đầu vào tính bằng byte (64 bit, 56 bit hiệu dụng).</summary>
    public const int KeyBytes = 8;

    /// <summary>Số vòng Feistel cố định của DES.</summary>
    public const int RoundCount = 16;

    /// <summary>Mã hoá một khối 64-bit bằng mảng 8 byte khoá.</summary>
    public static ulong EncryptBlock(ulong plainBlock64, ReadOnlySpan<byte> keyBytes)
    {
        DesKeyScheduleResult schedule = DesKeySchedule.Generate(keyBytes);
        return TransformBlock(plainBlock64, schedule, decrypting: false);
    }

    /// <summary>Giải mã một khối 64-bit bằng mảng 8 byte khoá (dùng khoá con theo thứ tự ngược K₁₆..K₁).</summary>
    public static ulong DecryptBlock(ulong cipherBlock64, ReadOnlySpan<byte> keyBytes)
    {
        DesKeyScheduleResult schedule = DesKeySchedule.Generate(keyBytes);
        return TransformBlock(cipherBlock64, schedule, decrypting: true);
    }

    /// <summary>Biến đổi một khối 64-bit và ghi lại trọn vẹn vết IP, 16 vòng Feistel và IP⁻¹.</summary>
    public static DesBlockTrace TraceBlock(
        int blockIndex,
        ReadOnlySpan<byte> blockBytes,
        DesKeyScheduleResult schedule,
        bool decrypting,
        bool hasPadding)
    {
        if (blockBytes.Length != BlockBytes)
        {
            throw new ArgumentException($"Khối DES phải dài đúng {BlockBytes} byte.", nameof(blockBytes));
        }

        ulong input64 = BinaryPrimitives.ReadUInt64BigEndian(blockBytes);
        ulong afterIp = DesTables.Permute(input64, 64, DesTables.InitialPermutation);

        uint left = (uint)(afterIp >> 32);
        uint right = (uint)(afterIp & 0xFFFFFFFFu);
        uint l0 = left;
        uint r0 = right;

        DesRoundTrace[] rounds = new DesRoundTrace[RoundCount];

        for (int roundIndex = 0; roundIndex < RoundCount; roundIndex++)
        {
            int subkeyIndex = decrypting ? RoundCount - 1 - roundIndex : roundIndex;
            DesSubkeyTrace subkeyTrace = schedule.Subkeys[subkeyIndex];

            uint leftIn = left;
            uint rightIn = right;

            ulong expanded48 = DesTables.Permute(rightIn, 32, DesTables.Expansion);
            ulong xored48 = expanded48 ^ subkeyTrace.Subkey48;

            DesSBoxStep[] sBoxSteps = new DesSBoxStep[8];
            uint sBoxCombined32 = 0;

            for (int boxIndex = 0; boxIndex < 8; boxIndex++)
            {
                // Tách 8 nhóm 6 bit liên tiếp từ trái sang phải (MSB → LSB).
                byte chunk6 = (byte)((xored48 >> (42 - (boxIndex * 6))) & 0x3Fu);
                // 2 bit đầu-cuối (b1, b6) chọn dòng 0..3; 4 bit giữa (b2..b5) chọn cột 0..15.
                int row = ((chunk6 & 0x20) >> 4) | (chunk6 & 0x01);
                int col = (chunk6 >> 1) & 0x0F;
                byte out4 = DesTables.SBoxes[boxIndex, row][col];

                sBoxCombined32 = (sBoxCombined32 << 4) | out4;
                sBoxSteps[boxIndex] = new DesSBoxStep(boxIndex + 1, chunk6, row, col, out4);
            }

            uint functionOut32 = (uint)DesTables.Permute(sBoxCombined32, 32, DesTables.PermutationP);
            uint leftOut = rightIn;
            uint rightOut = leftIn ^ functionOut32;

            rounds[roundIndex] = new DesRoundTrace(
                Round: roundIndex + 1,
                SubkeyNumber: subkeyTrace.Round,
                Subkey48: subkeyTrace.Subkey48,
                LeftIn: leftIn,
                RightIn: rightIn,
                ExpandedRight48: expanded48,
                Xored48: xored48,
                SBoxSteps: sBoxSteps,
                SBoxOut32: sBoxCombined32,
                FunctionOut32: functionOut32,
                LeftOut: leftOut,
                RightOut: rightOut);

            left = leftOut;
            right = rightOut;
        }

        // Sau vòng 16 luôn hoán đổi hai nửa thành R16 || L16 rồi mới áp dụng IP⁻¹
        // để phép giải mã giữ nguyên cùng cấu trúc vòng Feistel.
        ulong preOutput = ((ulong)right << 32) | left;
        ulong output64 = DesTables.Permute(preOutput, 64, DesTables.FinalPermutation);

        return new DesBlockTrace(
            BlockIndex: blockIndex,
            InputBytes: blockBytes.ToArray(),
            InputPreview: SymmetricKeyParser.DescribeBlockBytes(blockBytes),
            HasPadding: hasPadding,
            Input64: input64,
            AfterIp64: afterIp,
            L0: l0,
            R0: r0,
            Rounds: rounds,
            PreOutput64: preOutput,
            Output64: output64);
    }

    /// <summary>Mã hoá văn bản UTF-8 bằng DES (ECB + PKCS#7), xuất chuỗi Base64 kèm vết.</summary>
    public static DesOperationResult EncryptText(string plainText, ReadOnlySpan<byte> keyBytes, int maxTracedBlocks = 64)
    {
        ArgumentNullException.ThrowIfNull(plainText);
        ValidateMaxTracedBlocks(maxTracedBlocks);

        DesKeyScheduleResult schedule = DesKeySchedule.Generate(keyBytes);
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
        byte[] paddedBytes = Pkcs7Padding.Pad(plainBytes, BlockBytes);

        int blockCount = paddedBytes.Length / BlockBytes;
        byte[] cipherBytes = new byte[paddedBytes.Length];
        int traceLimit = Math.Min(blockCount, maxTracedBlocks);
        List<DesBlockTrace> traces = new(traceLimit);
        HashSet<ulong> seenPlainBlocks = [];
        int duplicateBlocks = 0;

        for (int index = 0; index < blockCount; index++)
        {
            ReadOnlySpan<byte> blockSlice = paddedBytes.AsSpan(index * BlockBytes, BlockBytes);
            ulong plainBlock = BinaryPrimitives.ReadUInt64BigEndian(blockSlice);

            if (!seenPlainBlocks.Add(plainBlock))
            {
                duplicateBlocks++;
            }

            ulong cipherBlock;
            if (index < traceLimit)
            {
                bool hasPadding = index == blockCount - 1;
                DesBlockTrace trace = TraceBlock(index + 1, blockSlice, schedule, decrypting: false, hasPadding);
                traces.Add(trace);
                cipherBlock = trace.Output64;
            }
            else
            {
                cipherBlock = TransformBlock(plainBlock, schedule, decrypting: false);
            }

            BinaryPrimitives.WriteUInt64BigEndian(cipherBytes.AsSpan(index * BlockBytes, BlockBytes), cipherBlock);
        }

        List<string> warnings = BuildWarnings(schedule, duplicateBlocks, blockCount, traceLimit);
        return new DesOperationResult(
            InputBytes: plainBytes,
            PaddedOrRawBlocks: paddedBytes,
            OutputBytes: cipherBytes,
            OutputText: Convert.ToBase64String(cipherBytes),
            Blocks: traces,
            TotalBlockCount: blockCount,
            TracesTruncated: blockCount > traceLimit,
            Warnings: warnings);
    }

    /// <summary>Giải mã chuỗi Base64 đã mã hoá bằng DES (ECB + PKCS#7) về văn bản UTF-8 kèm vết.</summary>
    public static DesOperationResult DecryptText(string base64CipherText, ReadOnlySpan<byte> keyBytes, int maxTracedBlocks = 64)
    {
        ArgumentNullException.ThrowIfNull(base64CipherText);
        ValidateMaxTracedBlocks(maxTracedBlocks);

        byte[] cipherBytes;
        try
        {
            cipherBytes = Convert.FromBase64String(base64CipherText.Trim());
        }
        catch (FormatException ex)
        {
            throw new FormatException(
                "Bản mã không phải chuỗi Base64 hợp lệ. Hãy dán đúng chuỗi Base64 sinh ra ở bước mã hoá.",
                ex);
        }

        if (cipherBytes.Length == 0 || cipherBytes.Length % BlockBytes != 0)
        {
            throw new FormatException(
                $"Bản mã DES dài {cipherBytes.Length} byte, phải là bội số dương của {BlockBytes} byte (64 bit).");
        }

        DesKeyScheduleResult schedule = DesKeySchedule.Generate(keyBytes);
        int blockCount = cipherBytes.Length / BlockBytes;
        byte[] decryptedPadded = new byte[cipherBytes.Length];
        int traceLimit = Math.Min(blockCount, maxTracedBlocks);
        List<DesBlockTrace> traces = new(traceLimit);

        for (int index = 0; index < blockCount; index++)
        {
            ReadOnlySpan<byte> blockSlice = cipherBytes.AsSpan(index * BlockBytes, BlockBytes);
            ulong plainBlock;

            if (index < traceLimit)
            {
                bool hasPadding = index == blockCount - 1;
                DesBlockTrace trace = TraceBlock(index + 1, blockSlice, schedule, decrypting: true, hasPadding);
                traces.Add(trace);
                plainBlock = trace.Output64;
            }
            else
            {
                ulong cipherBlock = BinaryPrimitives.ReadUInt64BigEndian(blockSlice);
                plainBlock = TransformBlock(cipherBlock, schedule, decrypting: true);
            }

            BinaryPrimitives.WriteUInt64BigEndian(decryptedPadded.AsSpan(index * BlockBytes, BlockBytes), plainBlock);
        }

        byte[] unpadded = Pkcs7Padding.Unpad(decryptedPadded, BlockBytes);
        string plainText = Encoding.UTF8.GetString(unpadded);
        List<string> warnings = BuildWarnings(schedule, duplicateBlocks: 0, blockCount, traceLimit);

        return new DesOperationResult(
            InputBytes: cipherBytes,
            PaddedOrRawBlocks: decryptedPadded,
            OutputBytes: unpadded,
            OutputText: plainText,
            Blocks: traces,
            TotalBlockCount: blockCount,
            TracesTruncated: blockCount > traceLimit,
            Warnings: warnings);
    }

    private static ulong TransformBlock(ulong input64, DesKeyScheduleResult schedule, bool decrypting)
    {
        ulong afterIp = DesTables.Permute(input64, 64, DesTables.InitialPermutation);
        uint left = (uint)(afterIp >> 32);
        uint right = (uint)(afterIp & 0xFFFFFFFFu);

        for (int roundIndex = 0; roundIndex < RoundCount; roundIndex++)
        {
            int subkeyIndex = decrypting ? RoundCount - 1 - roundIndex : roundIndex;
            ulong expanded48 = DesTables.Permute(right, 32, DesTables.Expansion);
            ulong xored48 = expanded48 ^ schedule.Subkeys[subkeyIndex].Subkey48;

            uint sBoxCombined32 = 0;
            for (int boxIndex = 0; boxIndex < 8; boxIndex++)
            {
                byte chunk6 = (byte)((xored48 >> (42 - (boxIndex * 6))) & 0x3Fu);
                int row = ((chunk6 & 0x20) >> 4) | (chunk6 & 0x01);
                int col = (chunk6 >> 1) & 0x0F;
                sBoxCombined32 = (sBoxCombined32 << 4) | DesTables.SBoxes[boxIndex, row][col];
            }

            uint functionOut = (uint)DesTables.Permute(sBoxCombined32, 32, DesTables.PermutationP);
            uint nextLeft = right;
            right = left ^ functionOut;
            left = nextLeft;
        }

        ulong preOutput = ((ulong)right << 32) | left;
        return DesTables.Permute(preOutput, 64, DesTables.FinalPermutation);
    }

    private static List<string> BuildWarnings(
        DesKeyScheduleResult schedule,
        int duplicateBlocks,
        int blockCount,
        int traceLimit)
    {
        List<string> warnings = [];

        if (schedule.IsWeakKey)
        {
            warnings.Add(
                "Khoá hiện tại là khoá yếu của DES (cả 16 khoá con giống hệt nhau): mã hoá hai lần "
                + "liên tiếp bằng cùng khoá này sẽ trả về đúng bản rõ ban đầu.");
        }

        if (duplicateBlocks > 0)
        {
            warnings.Add(
                $"Bản rõ có {duplicateBlocks} khối 64 bit lặp lại. Ở chế độ ECB, mỗi khối được mã hoá "
                + "độc lập nên khối rõ giống nhau luôn cho khối mã giống nhau, và nhìn bản mã vẫn biết "
                + "chỗ nào trong dữ liệu bị lặp.");
        }

        if (blockCount > traceLimit)
        {
            warnings.Add(
                $"Văn bản gồm {blockCount} khối; bảng vết chỉ hiển thị {traceLimit} khối đầu tiên để giữ giao diện mượt.");
        }

        return warnings;
    }

    private static void ValidateMaxTracedBlocks(int maxTracedBlocks)
    {
        if (maxTracedBlocks < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxTracedBlocks),
                maxTracedBlocks,
                "maxTracedBlocks phải ít nhất là 1.");
        }
    }
}
