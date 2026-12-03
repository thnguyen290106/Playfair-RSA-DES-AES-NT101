namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Đọc và ghi file khoá bí mật cho DES và AES theo định dạng văn bản có nhãn,
/// mở đọc trực tiếp được bằng Notepad.
/// </summary>
/// <remarks>
/// File đọc từ đĩa là dữ liệu không tin cậy: mọi sai sót về nhãn, thuật toán không
/// khớp (ví dụ nạp nhầm file khoá DES vào màn hình AES) hoặc độ dài hex đều ném
/// <see cref="FormatException"/> kèm mẫu định dạng chuẩn.
/// </remarks>
public static class SymmetricKeyFile
{
    private const string DesFormatSample = "algorithm = DES\nkey_hex = 133457799BBCDFF1";
    private const string AesFormatSample = "algorithm = AES-128\nkey_hex = 2B7E151628AED2A6ABF7158809CF4F3C";

    /// <summary>Định dạng nội dung file khoá DES (64-bit / 8 byte).</summary>
    public static string FormatDes(ReadOnlySpan<byte> keyBytes)
    {
        if (keyBytes.Length != DesCipher.KeyBytes)
        {
            throw new ArgumentException(
                $"Khoá DES phải dài đúng {DesCipher.KeyBytes} byte, nhận được {keyBytes.Length} byte.",
                nameof(keyBytes));
        }

        return string.Join(
            Environment.NewLine,
            "# Khoá bí mật DES (64 bit đầu vào, 56 bit hiệu dụng) — BÍ MẬT.",
            "# Ai có file này đều giải mã được mọi bản mã đã tạo bằng khoá này.",
            "algorithm = DES",
            $"key_hex = {Convert.ToHexString(keyBytes)}",
            string.Empty);
    }

    /// <summary>Đọc khoá DES từ nội dung file văn bản.</summary>
    public static byte[] ParseDes(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        Dictionary<string, string> labels = ReadLabels(text);

        if (!labels.TryGetValue("algorithm", out string? algorithm)
            || !labels.TryGetValue("key_hex", out string? keyHex))
        {
            throw new FormatException(
                "File khoá DES phải có đủ nhãn algorithm và key_hex. Định dạng đúng:"
                + Environment.NewLine + DesFormatSample);
        }

        if (!string.Equals(algorithm, "DES", StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException(
                $"File này chứa khoá của thuật toán \"{algorithm}\", không phải DES.");
        }

        try
        {
            return SymmetricKeyParser.Parse(keyHex, SymmetricKeyFormat.Hex, DesCipher.KeyBytes, "DES");
        }
        catch (ArgumentException ex)
        {
            throw new FormatException(ex.Message, ex);
        }
    }

    /// <summary>Định dạng nội dung file khoá AES (128 / 192 / 256 bit).</summary>
    public static string FormatAes(ReadOnlySpan<byte> keyBytes)
    {
        int keyBits = keyBytes.Length * 8;
        if (!AesKeySchedule.IsSupportedKeySizeBits(keyBits))
        {
            throw new ArgumentException(
                $"Khoá AES phải dài 16, 24 hoặc 32 byte (128, 192 hoặc 256 bit), nhận được {keyBytes.Length} byte.",
                nameof(keyBytes));
        }

        return string.Join(
            Environment.NewLine,
            $"# Khoá bí mật AES-{keyBits} — BÍ MẬT.",
            "# Ai có file này đều giải mã được mọi bản mã đã tạo bằng khoá này.",
            $"algorithm = AES-{keyBits}",
            $"key_hex = {Convert.ToHexString(keyBytes)}",
            string.Empty);
    }

    /// <summary>Đọc độ dài khoá (128/192/256) và mảng byte khoá AES từ nội dung file văn bản.</summary>
    public static (int KeySizeBits, byte[] KeyBytes) ParseAes(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        Dictionary<string, string> labels = ReadLabels(text);

        if (!labels.TryGetValue("algorithm", out string? algorithm)
            || !labels.TryGetValue("key_hex", out string? keyHex))
        {
            throw new FormatException(
                "File khoá AES phải có đủ nhãn algorithm và key_hex. Định dạng đúng:"
                + Environment.NewLine + AesFormatSample);
        }

        int expectedBits = algorithm.ToUpperInvariant() switch
        {
            "AES-128" => 128,
            "AES-192" => 192,
            "AES-256" => 256,
            _ => throw new FormatException(
                $"File này chứa khoá của thuật toán \"{algorithm}\", không phải AES-128, AES-192 hay AES-256."),
        };

        try
        {
            byte[] keyBytes = SymmetricKeyParser.Parse(
                keyHex,
                SymmetricKeyFormat.Hex,
                expectedBits / 8,
                $"AES-{expectedBits}");

            return (expectedBits, keyBytes);
        }
        catch (ArgumentException ex)
        {
            throw new FormatException(ex.Message, ex);
        }
    }

    private static Dictionary<string, string> ReadLabels(string text)
    {
        Dictionary<string, string> labels = new(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in text.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            int separator = line.IndexOf('=');
            if (separator < 0)
            {
                continue;
            }

            string label = line[..separator].Trim();
            string value = line[(separator + 1)..].Trim();
            labels[label] = value;
        }

        return labels;
    }
}
