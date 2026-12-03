using System.Security.Cryptography;
using System.Text;

namespace RSA_Playfair_NT101.Core;

/// <summary>Định dạng nhập khoá đối xứng trên giao diện.</summary>
public enum SymmetricKeyFormat
{
    /// <summary>Chuỗi thập lục phân (mỗi byte gồm 2 ký tự 0–9, A–F).</summary>
    Hex,

    /// <summary>Văn bản UTF-8 nguyên bản, có đúng số byte mà thuật toán yêu cầu.</summary>
    TextUtf8,
}

/// <summary>
/// Phân tích, định dạng và sinh ngẫu nhiên khoá đối xứng ở mức byte.
/// </summary>
/// <remarks>
/// Không tự băm hay kéo giãn chuỗi nhập thành khoá: người dùng thấy chính xác từng
/// byte đi vào quá trình sinh khoá con / mở rộng khoá, và nếu nhập lệch độ dài thì
/// ứng dụng báo rõ thay vì âm thầm cắt bớt hoặc bù 0.
/// </remarks>
public static class SymmetricKeyParser
{
    /// <summary>
    /// Chuyển chuỗi khoá sang mảng byte đúng <paramref name="expectedBytes"/> byte.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Khi chuỗi rỗng, chứa ký tự hex không hợp lệ hoặc không đủ/vượt số byte yêu cầu.
    /// </exception>
    public static byte[] Parse(
        string input,
        SymmetricKeyFormat format,
        int expectedBytes,
        string algorithmLabel)
    {
        ArgumentNullException.ThrowIfNull(input);

        if (expectedBytes < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(expectedBytes), expectedBytes, "Số byte khoá phải dương.");
        }

        return format switch
        {
            SymmetricKeyFormat.TextUtf8 => ParseTextUtf8(input, expectedBytes, algorithmLabel),
            SymmetricKeyFormat.Hex => ParseHex(input, expectedBytes, algorithmLabel),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Định dạng khoá không hỗ trợ."),
        };
    }

    /// <summary>Sinh ngẫu nhiên <paramref name="byteCount"/> byte bằng nguồn ngẫu nhiên an toàn và trả về chuỗi Hex.</summary>
    public static string GenerateRandomHex(int byteCount)
    {
        if (byteCount < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(byteCount), byteCount, "Số byte cần sinh phải dương.");
        }

        return Convert.ToHexString(RandomNumberGenerator.GetBytes(byteCount));
    }

    /// <summary>Chuyển mảng byte thành chuỗi hex phân cách từng byte bằng khoảng trắng để dễ soi bằng mắt.</summary>
    public static string FormatHexSpaced(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return string.Empty;
        }

        StringBuilder builder = new((bytes.Length * 3) - 1);
        for (int index = 0; index < bytes.Length; index++)
        {
            if (index > 0)
            {
                builder.Append(' ');
            }

            builder.Append(bytes[index].ToString("X2"));
        }

        return builder.ToString();
    }

    /// <summary>
    /// Diễn giải một khối byte thành chữ nếu là UTF-8 in được, ngược lại hiện dạng hex.
    /// </summary>
    public static string DescribeBlockBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return "(rỗng)";
        }

        try
        {
            string text = new UTF8Encoding(
                encoderShouldEmitUTF8Identifier: false,
                throwOnInvalidBytes: true).GetString(bytes);

            if (!text.Any(char.IsControl))
            {
                return text;
            }
        }
        catch (DecoderFallbackException)
        {
            // Khối chứa byte đệm hoặc cắt giữa ký tự UTF-8 nhiều byte: bình thường, hiện dạng hex.
        }

        return "0x" + Convert.ToHexString(bytes);
    }

    private static byte[] ParseTextUtf8(string input, int expectedBytes, string algorithmLabel)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(input);

        if (bytes.Length != expectedBytes)
        {
            throw new ArgumentException(
                $"Khoá {algorithmLabel} dạng chuỗi UTF-8 hiện dài {bytes.Length} byte ({input.Length} ký tự), "
                + $"cần đúng {expectedBytes} byte ({expectedBytes * 8} bit). "
                + "Lưu ý: ký tự tiếng Việt có dấu chiếm 2 hoặc 3 byte trong UTF-8.",
                nameof(input));
        }

        return bytes;
    }

    private static byte[] ParseHex(string input, int expectedBytes, string algorithmLabel)
    {
        StringBuilder cleaned = new(input.Length);
        foreach (char ch in input)
        {
            if (char.IsWhiteSpace(ch) || ch == '-' || ch == ':')
            {
                continue;
            }

            if (!char.IsAsciiHexDigit(ch))
            {
                throw new ArgumentException(
                    $"Khoá {algorithmLabel} dạng Hex chứa ký tự không hợp lệ '{ch}'. "
                    + "Chỉ chấp nhận chữ số 0–9 và chữ cái A–F (có thể cách nhau bằng khoảng trắng).",
                    nameof(input));
            }

            cleaned.Append(ch);
        }

        int expectedChars = expectedBytes * 2;
        if (cleaned.Length != expectedChars)
        {
            throw new ArgumentException(
                $"Khoá {algorithmLabel} dạng Hex hiện có {cleaned.Length} ký tự hex, "
                + $"cần đúng {expectedChars} ký tự ({expectedBytes} byte = {expectedBytes * 8} bit).",
                nameof(input));
        }

        return Convert.FromHexString(cleaned.ToString());
    }
}
