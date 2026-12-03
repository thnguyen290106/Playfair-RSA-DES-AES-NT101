namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Đệm và bỏ đệm dữ liệu theo chuẩn PKCS#7 cho các thuật toán mã khối.
/// </summary>
/// <remarks>
/// Mã khối chỉ xử lý được mảng byte có độ dài chia hết cho kích thước khối
/// (8 byte với DES, 16 byte với AES). PKCS#7 luôn chèn thêm từ <c>1</c> đến
/// <c>blockSize</c> byte ở cuối, mỗi byte mang chính giá trị số byte đã chèn.
/// Kể cả khi dữ liệu ban đầu đã chia hết cho <c>blockSize</c> (bao gồm mảng rỗng),
/// hàm vẫn chèn thêm trọn một khối đệm để lúc giải mã không bao giờ nhầm byte
/// cuối cùng của dữ liệu thật với byte đệm.
/// </remarks>
public static class Pkcs7Padding
{
    /// <summary>Đệm mảng byte về bội số của <paramref name="blockSize"/> theo PKCS#7.</summary>
    public static byte[] Pad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidateBlockSize(blockSize);

        int padLength = blockSize - (data.Length % blockSize);
        byte[] output = new byte[data.Length + padLength];
        data.CopyTo(output);
        Array.Fill(output, (byte)padLength, data.Length, padLength);
        return output;
    }

    /// <summary>
    /// Kiểm tra và gỡ bỏ phần đệm PKCS#7 ở cuối mảng đã giải mã.
    /// </summary>
    /// <exception cref="FormatException">
    /// Khi độ dài dữ liệu không chia hết cho kích thước khối hoặc các byte đệm
    /// không nhất quán (thường do giải mã bằng sai khoá hoặc bản mã bị sửa đổi).
    /// </exception>
    public static byte[] Unpad(ReadOnlySpan<byte> padded, int blockSize)
    {
        ValidateBlockSize(blockSize);

        if (padded.Length == 0 || padded.Length % blockSize != 0)
        {
            throw new FormatException(
                $"Dữ liệu sau giải mã dài {padded.Length} byte, không phải bội số dương của "
                + $"kích thước khối {blockSize} byte.");
        }

        int padLength = padded[^1];

        if (padLength < 1 || padLength > blockSize)
        {
            throw new FormatException(
                $"Đệm PKCS#7 không hợp lệ (byte cuối 0x{padLength:X2} nằm ngoài khoảng 0x01..0x{blockSize:X2}). "
                + "Nguyên nhân thường gặp là giải mã bằng sai khoá hoặc bản mã đã bị sửa đổi.");
        }

        // Kiểm tra toàn bộ padLength byte cuối cùng: chỉ kiểm tra byte cuối là chưa đủ,
        // vì giải mã sai khoá vẫn có xác suất 1/256 rơi trúng byte 0x01 hoặc 0x02 ngẫu nhiên.
        int mismatch = 0;
        int padStart = padded.Length - padLength;
        for (int index = padStart; index < padded.Length; index++)
        {
            mismatch |= padded[index] ^ padLength;
        }

        if (mismatch != 0)
        {
            throw new FormatException(
                $"Đệm PKCS#7 không hợp lệ: {padLength} byte cuối không đồng nhất bằng 0x{padLength:X2}. "
                + "Nguyên nhân thường gặp là giải mã bằng sai khoá hoặc bản mã đã bị sửa đổi.");
        }

        return padded[..padStart].ToArray();
    }

    private static void ValidateBlockSize(int blockSize)
    {
        if (blockSize is < 1 or > 255)
        {
            throw new ArgumentOutOfRangeException(
                nameof(blockSize),
                blockSize,
                "Kích thước khối cho PKCS#7 phải nằm trong khoảng 1..255 byte.");
        }
    }
}
