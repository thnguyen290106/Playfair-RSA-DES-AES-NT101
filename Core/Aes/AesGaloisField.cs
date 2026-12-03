namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Phép toán trên trường hữu hạn <c>GF(2⁸)</c> với đa thức tối giản
/// <c>m(x) = x⁸ + x⁴ + x³ + x + 1</c> (<c>0x11B</c>) dùng trong MixColumns và
/// InvMixColumns của AES.
/// </summary>
public static class AesGaloisField
{
    /// <summary>Phần dư khi rút gọn <c>x⁸ mod (x⁸ + x⁴ + x³ + x + 1) = x⁴ + x³ + x + 1</c>.</summary>
    private const byte IrreducibleLowByte = 0x1B;

    /// <summary>Nhân một phần tử với <c>x</c> (tức <c>0x02</c>) trong <c>GF(2⁸)</c>.</summary>
    public static byte XTime(byte value)
        => (byte)((value << 1) ^ ((value & 0x80) != 0 ? IrreducibleLowByte : 0x00));

    /// <summary>Nhân hai byte bất kỳ trong <c>GF(2⁸)</c> theo thuật toán nhân-cộng nhị phân.</summary>
    public static byte Multiply(byte a, byte b)
    {
        byte result = 0;

        for (int bit = 0; bit < 8 && b != 0; bit++)
        {
            if ((b & 1) != 0)
            {
                result ^= a;
            }

            a = XTime(a);
            b >>= 1;
        }

        return result;
    }
}
