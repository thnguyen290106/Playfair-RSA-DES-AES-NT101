using System.Buffers.Binary;

namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Mở rộng khoá AES (KeyExpansion) cho cả ba kích thước khoá chuẩn:
/// AES-128 (10 vòng, 11 khoá vòng), AES-192 (12 vòng, 13 khoá vòng) và
/// AES-256 (14 vòng, 15 khoá vòng).
/// </summary>
public static class AesKeySchedule
{
    /// <summary>Ba kích thước khoá chuẩn của AES tính bằng bit.</summary>
    public static readonly int[] SupportedKeySizesBits = [128, 192, 256];

    /// <summary>Kiểm tra độ dài khoá (bit) có thuộc tập 128 / 192 / 256 hay không.</summary>
    public static bool IsSupportedKeySizeBits(int keySizeBits)
        => keySizeBits is 128 or 192 or 256;

    /// <summary>Mở rộng mảng byte khoá (16 / 24 / 32 byte) thành đầy đủ các khoá vòng 128-bit.</summary>
    public static AesKeyScheduleResult Expand(ReadOnlySpan<byte> keyBytes)
    {
        int keyBits = keyBytes.Length * 8;
        (int nk, int nr) = keyBits switch
        {
            128 => (4, 10),
            192 => (6, 12),
            256 => (8, 14),
            _ => throw new ArgumentException(
                $"Khoá AES phải dài 16, 24 hoặc 32 byte (128, 192 hoặc 256 bit), nhận được {keyBytes.Length} byte.",
                nameof(keyBytes)),
        };

        int totalWords = 4 * (nr + 1);
        uint[] words = new uint[totalWords];
        AesWordTrace[] wordTraces = new AesWordTrace[totalWords];

        for (int index = 0; index < nk; index++)
        {
            uint word = BinaryPrimitives.ReadUInt32BigEndian(keyBytes.Slice(index * 4, 4));
            words[index] = word;
            wordTraces[index] = new AesWordTrace(index, word, "Sao chép từ khoá gốc");
        }

        for (int index = nk; index < totalWords; index++)
        {
            uint temp = words[index - 1];
            string note;

            if (index % nk == 0)
            {
                byte rconByte = AesTables.Rcon[index / nk];
                uint rconWord = (uint)rconByte << 24;
                temp = SubWord(RotWord(temp)) ^ rconWord;
                note = $"w[{index - nk}] ⊕ SubWord(RotWord(w[{index - 1}])) ⊕ Rcon[{index / nk}] (0x{rconByte:X2})";
            }
            else if (nk == 8 && index % nk == 4)
            {
                // Nhánh bắt buộc riêng của AES-256: khi Nk = 8 và i ≡ 4 (mod 8), từ tạm đi qua
                // thêm phép thay thế SubWord (không RotWord, không XOR Rcon) trước khi cộng với w[i-8].
                temp = SubWord(temp);
                note = $"w[{index - nk}] ⊕ SubWord(w[{index - 1}]) (nhánh AES-256)";
            }
            else
            {
                note = $"w[{index - nk}] ⊕ w[{index - 1}]";
            }

            words[index] = words[index - nk] ^ temp;
            wordTraces[index] = new AesWordTrace(index, words[index], note);
        }

        AesRoundKeyInfo[] roundKeys = new AesRoundKeyInfo[nr + 1];

        for (int round = 0; round <= nr; round++)
        {
            byte[] roundKeyBytes = new byte[AesCipher.BlockBytes];
            AesWordTrace[] roundWords = new AesWordTrace[4];

            for (int col = 0; col < 4; col++)
            {
                int wordIndex = (round * 4) + col;
                BinaryPrimitives.WriteUInt32BigEndian(roundKeyBytes.AsSpan(col * 4, 4), words[wordIndex]);
                roundWords[col] = wordTraces[wordIndex];
            }

            roundKeys[round] = new AesRoundKeyInfo(round, roundKeyBytes, roundWords);
        }

        return new AesKeyScheduleResult(
            KeySizeBits: keyBits,
            Nk: nk,
            Nr: nr,
            RawKey: keyBytes.ToArray(),
            RoundKeys: roundKeys);
    }

    private static uint RotWord(uint word) => (word << 8) | (word >> 24);

    private static uint SubWord(uint word)
        => ((uint)AesTables.SBox[(byte)(word >> 24)] << 24)
            | ((uint)AesTables.SBox[(byte)(word >> 16)] << 16)
            | ((uint)AesTables.SBox[(byte)(word >> 8)] << 8)
            | AesTables.SBox[(byte)word];
}
