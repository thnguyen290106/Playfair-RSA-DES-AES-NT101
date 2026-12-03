using System.Buffers.Binary;

namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Sinh 16 khoá con 48-bit (<c>K₁..K₁₆</c>) cho DES từ khoá 64-bit đầu vào qua
/// PC-1, dịch vòng trái trên hai thanh ghi 28-bit và PC-2.
/// </summary>
public static class DesKeySchedule
{
    private const uint Mask28Bit = 0x0FFFFFFFu;

    /// <summary>
    /// Mở rộng khoá 8 byte thành 16 khoá con 48-bit kèm toàn bộ trạng thái trung gian.
    /// </summary>
    public static DesKeyScheduleResult Generate(ReadOnlySpan<byte> keyBytes)
    {
        if (keyBytes.Length != DesCipher.KeyBytes)
        {
            throw new ArgumentException(
                $"Khoá DES phải dài đúng {DesCipher.KeyBytes} byte (64 bit), nhận được {keyBytes.Length} byte.",
                nameof(keyBytes));
        }

        ulong key64 = BinaryPrimitives.ReadUInt64BigEndian(keyBytes);

        // Ghi nhận 8 bit kiểm tra chẵn lẻ (vị trí 8, 16, ..., 64) bị PC-1 loại bỏ.
        int[] parityBits = new int[8];
        for (int byteIndex = 0; byteIndex < 8; byteIndex++)
        {
            parityBits[byteIndex] = keyBytes[byteIndex] & 1;
        }

        ulong permuted56 = DesTables.Permute(key64, 64, DesTables.Pc1);
        uint c = (uint)((permuted56 >> 28) & Mask28Bit);
        uint d = (uint)(permuted56 & Mask28Bit);
        uint c0 = c;
        uint d0 = d;

        DesSubkeyTrace[] subkeys = new DesSubkeyTrace[16];

        for (int roundIndex = 0; roundIndex < 16; roundIndex++)
        {
            int shift = DesTables.LeftShifts[roundIndex];
            c = RotateLeft28(c, shift);
            d = RotateLeft28(d, shift);

            ulong combined56 = ((ulong)c << 28) | d;
            ulong subkey48 = DesTables.Permute(combined56, 56, DesTables.Pc2);

            subkeys[roundIndex] = new DesSubkeyTrace(
                Round: roundIndex + 1,
                ShiftBits: shift,
                C28: c,
                D28: d,
                Subkey48: subkey48);
        }

        // Khoá yếu kinh điển của DES có C0, D0 gồm toàn 0 hoặc toàn 1 nên cả 16 khoá con
        // đều giống nhau (K1 = K2 = ... = K16), khiến mã hoá hai lần liên tiếp trả về bản rõ.
        bool isWeakKey = subkeys.All(step => step.Subkey48 == subkeys[0].Subkey48);

        return new DesKeyScheduleResult(
            RawKey: keyBytes.ToArray(),
            Key64: key64,
            Permuted56: permuted56,
            C0: c0,
            D0: d0,
            DroppedParityBits: parityBits,
            Subkeys: subkeys,
            IsWeakKey: isWeakKey);
    }

    /// <summary>
    /// Dịch vòng trái trên nửa khoá 28-bit. Phải chặn bằng mặt nạ <c>0x0FFFFFFF</c>
    /// vì kiểu <see cref="uint"/> có 32 bit — nếu không chặn, 4 bit cao tràn sang sẽ
    /// quay ngược lại vào bit thấp ở vòng kế tiếp.
    /// </summary>
    private static uint RotateLeft28(uint value, int shift)
        => ((value << shift) | (value >> (28 - shift))) & Mask28Bit;
}
