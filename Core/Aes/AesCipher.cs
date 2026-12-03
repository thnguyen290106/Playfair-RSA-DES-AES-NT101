using System.Text;

namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Mã hoá và giải mã AES thuần (AES-128, AES-192, AES-256; khối 128 bit = ma trận
/// trạng thái <c>State 4×4</c>) kèm vết biến đổi qua từng phép tính của từng vòng.
/// </summary>
/// <remarks>
/// <para>
/// Quy ước quan trọng nhất của AES: khối 16 byte được nạp vào ma trận <c>State 4×4</c>
/// <strong>theo cột (column-major)</strong>, tức ô tại <c>(hàng r, cột c)</c> nằm ở chỉ số
/// <c>r + 4·c</c> trong mảng 16 byte. Nạp theo hàng sẽ làm lệch trục của <c>ShiftRows</c>
/// và <c>MixColumns</c>, cho kết quả không tương thích với chuẩn FIPS 197.
/// </para>
/// <para>
/// Văn bản nhiều khối được xử lý theo chế độ khối độc lập (ECB) kết hợp đệm PKCS#7.
/// </para>
/// </remarks>
public static class AesCipher
{
    /// <summary>Kích thước mỗi khối dữ liệu AES tính bằng byte (128 bit).</summary>
    public const int BlockBytes = 16;

    /// <summary>Mã hoá một khối 16 byte bằng khoá AES-128 / 192 / 256.</summary>
    public static byte[] EncryptBlock(ReadOnlySpan<byte> plainBlock16, ReadOnlySpan<byte> keyBytes)
    {
        ValidateBlockLength(plainBlock16);
        AesKeyScheduleResult schedule = AesKeySchedule.Expand(keyBytes);
        return EncryptBlockCore(plainBlock16, schedule);
    }

    /// <summary>Giải mã một khối 16 byte bằng khoá AES-128 / 192 / 256.</summary>
    public static byte[] DecryptBlock(ReadOnlySpan<byte> cipherBlock16, ReadOnlySpan<byte> keyBytes)
    {
        ValidateBlockLength(cipherBlock16);
        AesKeyScheduleResult schedule = AesKeySchedule.Expand(keyBytes);
        return DecryptBlockCore(cipherBlock16, schedule);
    }

    /// <summary>Mã hoá một khối 16 byte và ghi lại trọn vẹn vết <c>State 4×4</c> qua các vòng <c>0..Nr</c>.</summary>
    public static AesBlockTrace TraceEncryptBlock(
        int blockIndex,
        ReadOnlySpan<byte> blockBytes,
        AesKeyScheduleResult schedule,
        bool hasPadding)
    {
        ValidateBlockLength(blockBytes);

        byte[] state = blockBytes.ToArray();
        AesRoundTrace[] rounds = new AesRoundTrace[schedule.Nr + 1];

        // Vòng 0: chỉ thực hiện AddRoundKey ban đầu với K0.
        byte[] start0 = (byte[])state.Clone();
        byte[] key0 = schedule.RoundKeys[0].KeyBytes;
        AddRoundKey(state, key0);
        rounds[0] = new AesRoundTrace(
            Round: 0,
            IsDecrypt: false,
            RoundKeyIndex: 0,
            StartState: start0,
            Step1State: null,
            Step1Name: null,
            Step2State: null,
            Step2Name: null,
            Step3State: null,
            Step3Name: null,
            RoundKey: (byte[])key0.Clone(),
            EndState: (byte[])state.Clone());

        // Các vòng chính 1..Nr-1 và vòng cuối Nr (lược bỏ MixColumns).
        for (int round = 1; round <= schedule.Nr; round++)
        {
            byte[] start = (byte[])state.Clone();

            SubBytes(state);
            byte[] afterSub = (byte[])state.Clone();

            ShiftRows(state);
            byte[] afterShift = (byte[])state.Clone();

            byte[]? afterMix = null;
            if (round < schedule.Nr)
            {
                MixColumns(state);
                afterMix = (byte[])state.Clone();
            }

            byte[] roundKey = schedule.RoundKeys[round].KeyBytes;
            AddRoundKey(state, roundKey);

            rounds[round] = new AesRoundTrace(
                Round: round,
                IsDecrypt: false,
                RoundKeyIndex: round,
                StartState: start,
                Step1State: afterSub,
                Step1Name: "SubBytes",
                Step2State: afterShift,
                Step2Name: "ShiftRows",
                Step3State: afterMix,
                Step3Name: round < schedule.Nr ? "MixColumns" : null,
                RoundKey: (byte[])roundKey.Clone(),
                EndState: (byte[])state.Clone());
        }

        return new AesBlockTrace(
            BlockIndex: blockIndex,
            InputBytes: blockBytes.ToArray(),
            InputPreview: SymmetricKeyParser.DescribeBlockBytes(blockBytes),
            HasPadding: hasPadding,
            OutputBytes: state,
            Rounds: rounds);
    }

    /// <summary>Giải mã một khối 16 byte và ghi lại trọn vẹn vết <c>State 4×4</c> qua các vòng <c>0..Nr</c>.</summary>
    public static AesBlockTrace TraceDecryptBlock(
        int blockIndex,
        ReadOnlySpan<byte> blockBytes,
        AesKeyScheduleResult schedule,
        bool hasPadding)
    {
        ValidateBlockLength(blockBytes);

        byte[] state = blockBytes.ToArray();
        AesRoundTrace[] rounds = new AesRoundTrace[schedule.Nr + 1];

        // Vòng 0 giải mã: AddRoundKey ban đầu với khoá vòng cuối K_Nr.
        byte[] start0 = (byte[])state.Clone();
        byte[] keyLast = schedule.RoundKeys[schedule.Nr].KeyBytes;
        AddRoundKey(state, keyLast);
        rounds[0] = new AesRoundTrace(
            Round: 0,
            IsDecrypt: true,
            RoundKeyIndex: schedule.Nr,
            StartState: start0,
            Step1State: null,
            Step1Name: null,
            Step2State: null,
            Step2Name: null,
            Step3State: null,
            Step3Name: null,
            RoundKey: (byte[])keyLast.Clone(),
            EndState: (byte[])state.Clone());

        // Vòng 1..Nr-1: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns.
        // Vòng cuối Nr: InvShiftRows → InvSubBytes → AddRoundKey (không có InvMixColumns).
        for (int round = 1; round <= schedule.Nr; round++)
        {
            int keyIndex = schedule.Nr - round;
            byte[] start = (byte[])state.Clone();

            InvShiftRows(state);
            byte[] afterInvShift = (byte[])state.Clone();

            InvSubBytes(state);
            byte[] afterInvSub = (byte[])state.Clone();

            byte[] roundKey = schedule.RoundKeys[keyIndex].KeyBytes;
            AddRoundKey(state, roundKey);
            byte[] afterAddKey = (byte[])state.Clone();

            if (round < schedule.Nr)
            {
                InvMixColumns(state);
            }

            rounds[round] = new AesRoundTrace(
                Round: round,
                IsDecrypt: true,
                RoundKeyIndex: keyIndex,
                StartState: start,
                Step1State: afterInvShift,
                Step1Name: "InvShiftRows",
                Step2State: afterInvSub,
                Step2Name: "InvSubBytes",
                Step3State: round < schedule.Nr ? afterAddKey : null,
                Step3Name: round < schedule.Nr ? "AddRoundKey" : null,
                RoundKey: (byte[])roundKey.Clone(),
                EndState: (byte[])state.Clone());
        }

        return new AesBlockTrace(
            BlockIndex: blockIndex,
            InputBytes: blockBytes.ToArray(),
            InputPreview: SymmetricKeyParser.DescribeBlockBytes(blockBytes),
            HasPadding: hasPadding,
            OutputBytes: state,
            Rounds: rounds);
    }

    /// <summary>Mã hoá văn bản UTF-8 bằng AES (ECB + PKCS#7), xuất chuỗi Base64 kèm vết.</summary>
    public static AesOperationResult EncryptText(string plainText, ReadOnlySpan<byte> keyBytes, int maxTracedBlocks = 64)
    {
        ArgumentNullException.ThrowIfNull(plainText);
        ValidateMaxTracedBlocks(maxTracedBlocks);

        AesKeyScheduleResult schedule = AesKeySchedule.Expand(keyBytes);
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
        byte[] paddedBytes = Pkcs7Padding.Pad(plainBytes, BlockBytes);

        int blockCount = paddedBytes.Length / BlockBytes;
        byte[] cipherBytes = new byte[paddedBytes.Length];
        int traceLimit = Math.Min(blockCount, maxTracedBlocks);
        List<AesBlockTrace> traces = new(traceLimit);
        HashSet<string> seenBlocks = [];
        int duplicateBlocks = 0;

        for (int index = 0; index < blockCount; index++)
        {
            ReadOnlySpan<byte> blockSlice = paddedBytes.AsSpan(index * BlockBytes, BlockBytes);
            if (!seenBlocks.Add(Convert.ToHexString(blockSlice)))
            {
                duplicateBlocks++;
            }

            byte[] encryptedBlock;
            if (index < traceLimit)
            {
                bool hasPadding = index == blockCount - 1;
                AesBlockTrace trace = TraceEncryptBlock(index + 1, blockSlice, schedule, hasPadding);
                traces.Add(trace);
                encryptedBlock = trace.OutputBytes;
            }
            else
            {
                encryptedBlock = EncryptBlockCore(blockSlice, schedule);
            }

            encryptedBlock.CopyTo(cipherBytes, index * BlockBytes);
        }

        List<string> warnings = BuildWarnings(duplicateBlocks, blockCount, traceLimit);
        return new AesOperationResult(
            KeySizeBits: schedule.KeySizeBits,
            InputBytes: plainBytes,
            PaddedOrRawBlocks: paddedBytes,
            OutputBytes: cipherBytes,
            OutputText: Convert.ToBase64String(cipherBytes),
            Blocks: traces,
            TotalBlockCount: blockCount,
            TracesTruncated: blockCount > traceLimit,
            Warnings: warnings);
    }

    /// <summary>Giải mã chuỗi Base64 đã mã hoá bằng AES (ECB + PKCS#7) về văn bản UTF-8 kèm vết.</summary>
    public static AesOperationResult DecryptText(string base64CipherText, ReadOnlySpan<byte> keyBytes, int maxTracedBlocks = 64)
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
                $"Bản mã AES dài {cipherBytes.Length} byte, phải là bội số dương của {BlockBytes} byte (128 bit).");
        }

        AesKeyScheduleResult schedule = AesKeySchedule.Expand(keyBytes);
        int blockCount = cipherBytes.Length / BlockBytes;
        byte[] decryptedPadded = new byte[cipherBytes.Length];
        int traceLimit = Math.Min(blockCount, maxTracedBlocks);
        List<AesBlockTrace> traces = new(traceLimit);

        for (int index = 0; index < blockCount; index++)
        {
            ReadOnlySpan<byte> blockSlice = cipherBytes.AsSpan(index * BlockBytes, BlockBytes);
            byte[] plainBlock;

            if (index < traceLimit)
            {
                bool hasPadding = index == blockCount - 1;
                AesBlockTrace trace = TraceDecryptBlock(index + 1, blockSlice, schedule, hasPadding);
                traces.Add(trace);
                plainBlock = trace.OutputBytes;
            }
            else
            {
                plainBlock = DecryptBlockCore(blockSlice, schedule);
            }

            plainBlock.CopyTo(decryptedPadded, index * BlockBytes);
        }

        byte[] unpadded = Pkcs7Padding.Unpad(decryptedPadded, BlockBytes);
        string plainText = Encoding.UTF8.GetString(unpadded);
        List<string> warnings = BuildWarnings(duplicateBlocks: 0, blockCount, traceLimit);

        return new AesOperationResult(
            KeySizeBits: schedule.KeySizeBits,
            InputBytes: cipherBytes,
            PaddedOrRawBlocks: decryptedPadded,
            OutputBytes: unpadded,
            OutputText: plainText,
            Blocks: traces,
            TotalBlockCount: blockCount,
            TracesTruncated: blockCount > traceLimit,
            Warnings: warnings);
    }

    /// <summary>
    /// Chuyển trạng thái 16 byte (lưu theo cột) thành danh sách 16 ô hex xếp theo hàng
    /// để bind trực tiếp vào <c>UniformGrid Columns="4"</c>.
    /// </summary>
    public static IReadOnlyList<string> ToRowMajorGridHex(ReadOnlySpan<byte> columnMajorState)
    {
        ValidateBlockLength(columnMajorState);

        string[] grid = new string[BlockBytes];
        for (int row = 0; row < 4; row++)
        {
            for (int col = 0; col < 4; col++)
            {
                grid[(row * 4) + col] = columnMajorState[(col * 4) + row].ToString("X2");
            }
        }

        return grid;
    }

    private static byte[] EncryptBlockCore(ReadOnlySpan<byte> plainBlock16, AesKeyScheduleResult schedule)
    {
        byte[] state = plainBlock16.ToArray();
        AddRoundKey(state, schedule.RoundKeys[0].KeyBytes);

        for (int round = 1; round <= schedule.Nr; round++)
        {
            SubBytes(state);
            ShiftRows(state);
            if (round < schedule.Nr)
            {
                MixColumns(state);
            }

            AddRoundKey(state, schedule.RoundKeys[round].KeyBytes);
        }

        return state;
    }

    private static byte[] DecryptBlockCore(ReadOnlySpan<byte> cipherBlock16, AesKeyScheduleResult schedule)
    {
        byte[] state = cipherBlock16.ToArray();
        AddRoundKey(state, schedule.RoundKeys[schedule.Nr].KeyBytes);

        for (int round = 1; round <= schedule.Nr; round++)
        {
            InvShiftRows(state);
            InvSubBytes(state);
            AddRoundKey(state, schedule.RoundKeys[schedule.Nr - round].KeyBytes);
            if (round < schedule.Nr)
            {
                InvMixColumns(state);
            }
        }

        return state;
    }

    private static void AddRoundKey(byte[] state, ReadOnlySpan<byte> roundKey)
    {
        for (int index = 0; index < BlockBytes; index++)
        {
            state[index] ^= roundKey[index];
        }
    }

    private static void SubBytes(byte[] state)
    {
        for (int index = 0; index < BlockBytes; index++)
        {
            state[index] = AesTables.SBox[state[index]];
        }
    }

    private static void InvSubBytes(byte[] state)
    {
        for (int index = 0; index < BlockBytes; index++)
        {
            state[index] = AesTables.InvSBox[state[index]];
        }
    }

    /// <summary>
    /// Dịch vòng trái từng hàng của ma trận State: hàng 0 giữ nguyên, hàng 1 dịch 1 cột,
    /// hàng 2 dịch 2 cột, hàng 3 dịch 3 cột. Vì State lưu theo cột nên hàng r nằm ở các
    /// chỉ số <c>r, r+4, r+8, r+12</c>.
    /// </summary>
    private static void ShiftRows(byte[] state)
    {
        // Hàng 1: dịch trái 1 cột
        (state[1], state[5], state[9], state[13]) = (state[5], state[9], state[13], state[1]);
        // Hàng 2: dịch trái 2 cột
        (state[2], state[6], state[10], state[14]) = (state[10], state[14], state[2], state[6]);
        // Hàng 3: dịch trái 3 cột (tương đương dịch phải 1 cột)
        (state[3], state[7], state[11], state[15]) = (state[15], state[3], state[7], state[11]);
    }

    /// <summary>Dịch vòng phải từng hàng theo đúng số cột tương ứng: 0, 1, 2, 3.</summary>
    private static void InvShiftRows(byte[] state)
    {
        // Hàng 1: dịch phải 1 cột
        (state[1], state[5], state[9], state[13]) = (state[13], state[1], state[5], state[9]);
        // Hàng 2: dịch phải 2 cột
        (state[2], state[6], state[10], state[14]) = (state[10], state[14], state[2], state[6]);
        // Hàng 3: dịch phải 3 cột (tương đương dịch trái 1 cột)
        (state[3], state[7], state[11], state[15]) = (state[7], state[11], state[15], state[3]);
    }

    /// <summary>
    /// Nhân từng cột 4 byte của State với đa thức cố định <c>c(x) = 03x³ + 01x² + 01x + 02</c>
    /// modulo <c>x⁴ + 1</c> trên <c>GF(2⁸)</c>.
    /// </summary>
    private static void MixColumns(byte[] state)
    {
        for (int col = 0; col < 4; col++)
        {
            int offset = col * 4;
            byte s0 = state[offset];
            byte s1 = state[offset + 1];
            byte s2 = state[offset + 2];
            byte s3 = state[offset + 3];

            state[offset] = (byte)(AesGaloisField.Multiply(0x02, s0) ^ AesGaloisField.Multiply(0x03, s1) ^ s2 ^ s3);
            state[offset + 1] = (byte)(s0 ^ AesGaloisField.Multiply(0x02, s1) ^ AesGaloisField.Multiply(0x03, s2) ^ s3);
            state[offset + 2] = (byte)(s0 ^ s1 ^ AesGaloisField.Multiply(0x02, s2) ^ AesGaloisField.Multiply(0x03, s3));
            state[offset + 3] = (byte)(AesGaloisField.Multiply(0x03, s0) ^ s1 ^ s2 ^ AesGaloisField.Multiply(0x02, s3));
        }
    }

    /// <summary>
    /// Nhân từng cột 4 byte với đa thức nghịch đảo <c>c⁻¹(x) = 0Bx³ + 0Dx² + 09x + 0E</c>
    /// modulo <c>x⁴ + 1</c> trên <c>GF(2⁸)</c>.
    /// </summary>
    private static void InvMixColumns(byte[] state)
    {
        for (int col = 0; col < 4; col++)
        {
            int offset = col * 4;
            byte s0 = state[offset];
            byte s1 = state[offset + 1];
            byte s2 = state[offset + 2];
            byte s3 = state[offset + 3];

            state[offset] = (byte)(
                AesGaloisField.Multiply(0x0E, s0)
                ^ AesGaloisField.Multiply(0x0B, s1)
                ^ AesGaloisField.Multiply(0x0D, s2)
                ^ AesGaloisField.Multiply(0x09, s3));
            state[offset + 1] = (byte)(
                AesGaloisField.Multiply(0x09, s0)
                ^ AesGaloisField.Multiply(0x0E, s1)
                ^ AesGaloisField.Multiply(0x0B, s2)
                ^ AesGaloisField.Multiply(0x0D, s3));
            state[offset + 2] = (byte)(
                AesGaloisField.Multiply(0x0D, s0)
                ^ AesGaloisField.Multiply(0x09, s1)
                ^ AesGaloisField.Multiply(0x0E, s2)
                ^ AesGaloisField.Multiply(0x0B, s3));
            state[offset + 3] = (byte)(
                AesGaloisField.Multiply(0x0B, s0)
                ^ AesGaloisField.Multiply(0x0D, s1)
                ^ AesGaloisField.Multiply(0x09, s2)
                ^ AesGaloisField.Multiply(0x0E, s3));
        }
    }

    private static List<string> BuildWarnings(int duplicateBlocks, int blockCount, int traceLimit)
    {
        List<string> warnings = [];

        if (duplicateBlocks > 0)
        {
            warnings.Add(
                $"Bản rõ có {duplicateBlocks} khối 128 bit lặp lại. Ở chế độ ECB, mỗi khối được mã hoá "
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

    private static void ValidateBlockLength(ReadOnlySpan<byte> block)
    {
        if (block.Length != BlockBytes)
        {
            throw new ArgumentException(
                $"Khối AES phải dài đúng {BlockBytes} byte (128 bit), nhận được {block.Length} byte.",
                nameof(block));
        }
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
