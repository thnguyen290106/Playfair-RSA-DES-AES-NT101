using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace RSA_Playfair_NT101.Core;

/// <summary>
/// Kết quả ký một bản tin, kèm các giá trị trung gian để hiển thị.
/// </summary>
/// <param name="Signature">Chữ ký <c>s = EM^d mod n</c>.</param>
/// <param name="HashHex">Giá trị băm SHA-256 dạng hex, trước khi đệm.</param>
/// <param name="HashValue">
/// Giá trị băm dưới dạng số nguyên. Đây là số 256 bit của bản băm, <em>không phải</em>
/// số thực sự được ký — số được ký là <c>EM</c>, xem <paramref name="EncodedMessageHex"/>.
/// </param>
/// <param name="EncodedMessageHex">
/// Bản băm sau khi đệm PKCS#1 v1.5, dạng hex, dài đúng bằng số byte của <c>n</c>.
/// Đây là bước 3 trong sơ đồ ký của X.509.
/// </param>
public sealed record RsaSignatureResult(
    BigInteger Signature,
    string HashHex,
    BigInteger HashValue,
    string EncodedMessageHex);

/// <summary>
/// Kết quả kiểm tra chữ ký, kèm hai giá trị băm để người dùng thấy chúng khớp
/// hay lệch nhau ở đâu.
/// </summary>
/// <param name="IsValid">Chữ ký có hợp lệ hay không.</param>
/// <param name="ExpectedHashHex">Băm tính lại từ bản tin hiện tại.</param>
/// <param name="RecoveredHashHex">
/// Băm bóc ra từ chữ ký bằng khoá công khai. Khi <c>EM′</c> sai cấu trúc đệm thì không
/// có bản băm nào để bóc, ô này chứa câu giải thích trong ngoặc thay vì giá trị hex.
/// </param>
public sealed record RsaVerificationResult(
    bool IsValid,
    string ExpectedHashHex,
    string RecoveredHashHex);

/// <summary>
/// Kết quả bóc lớp đệm khỏi <c>EM′ = s^e mod n</c>, dùng để hiển thị bước trung gian.
/// </summary>
/// <remarks>
/// Đệm sai không phải lỗi lập trình mà là dấu hiệu chữ ký giả, nên bản ghi này mang một
/// lá cờ thay vì để hàm bóc đệm ném ngoại lệ: giao diện cần ra được phán quyết
/// "KHÔNG HỢP LỆ", không phải một băng lỗi đỏ.
/// </remarks>
/// <param name="EncodedMessageHex">Toàn bộ <c>EM′</c> dạng hex, dài đúng số byte của <c>n</c>.</param>
/// <param name="HashHex">Bản băm bóc ra được, rỗng nếu đệm sai cấu trúc.</param>
/// <param name="PaddingValid">Lớp đệm có đúng cấu trúc EMSA-PKCS1-v1_5 hay không.</param>
/// <param name="PaddingProblem">Câu giải thích chỗ sai, rỗng khi đệm đúng.</param>
public sealed record RsaSignatureDecoding(
    string EncodedMessageHex,
    string HashHex,
    bool PaddingValid,
    string PaddingProblem);

/// <summary>
/// Chữ ký số RSA theo EMSA-PKCS1-v1_5 (RFC 8017 §9.2): băm bản tin bằng SHA-256, bọc
/// giá trị băm vào một khối có cấu trúc rồi mới ký bằng khoá riêng.
/// </summary>
/// <remarks>
/// <para>
/// Vì sao phải băm trước khi ký? Ba lý do: bản tin dài hơn <c>n</c> thì không ký
/// trực tiếp được; băm cho độ dài cố định nên chỉ cần một phép luỹ thừa; và băm
/// làm chữ ký phụ thuộc toàn bộ nội dung, sửa một ký tự là giá trị băm đổi hoàn toàn.
/// </para>
/// <para>
/// Vì sao còn phải đệm? Ký thẳng giá trị băm thì chữ ký không nói được nó băm bằng
/// thuật toán nào, và không thư viện chuẩn nào xác minh nổi. Lớp đệm lấp đúng chỗ
/// trống đó — khối <c>EM</c> dài đúng bằng <c>n</c> và mang theo mã DER của SHA-256:
/// </para>
/// <code>
/// EM = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ T          (đúng k byte, k = số byte của n)
/// T  = 3031300D060960864801650304020105000420 ‖ SHA256(m)     (19 + 32 = 51 byte)
/// PS = 0xFF lặp lại (k − 51 − 3) lần        (chuẩn đòi ít nhất 8 byte)
/// </code>
/// <para>
/// Byte <c>0x00</c> mở đầu làm <c>EM &lt; 2^(8(k−1)) ≤ n</c>, nên khối đệm không bao giờ
/// tràn modulus. Chữ ký vẫn <em>tất định</em>: cùng bản tin và cùng khoá luôn cho cùng
/// chữ ký, vì <c>PS</c> là hằng số chứ không phải muối ngẫu nhiên như PSS.
/// </para>
/// <para>
/// Phần mã hoá của app (<see cref="RsaCipher"/>) vẫn cố ý không đệm — đó là hai chuyện
/// khác nhau, và chỉ phần chữ ký cần đúng chuẩn để đối chiếu được với chứng chỉ thật.
/// </para>
/// </remarks>
public static class RsaSignature
{
    /// <summary>
    /// Độ dài khoá tối thiểu để ký được SHA-256.
    /// </summary>
    /// <remarks>
    /// Ràng buộc thật của EMSA-PKCS1-v1_5 là <c>k ≥ 62</c> byte, tức 496 bit: khối đệm
    /// phải chứa 51 byte DigestInfo, 3 byte cấu trúc và ít nhất 8 byte <c>0xFF</c>. Mốc
    /// 512 bit vừa thoả điều kiện đó vừa để dư khoảng an toàn. Không được lách bằng cách
    /// lấy <c>hash mod n</c>: khi đó nhiều bản tin khác nhau cho cùng giá trị ký, và chữ
    /// ký mất hoàn toàn ý nghĩa.
    /// </remarks>
    public const int MinimumKeySizeBitsForSigning = 512;

    /// <summary>
    /// Tiền tố DER của DigestInfo cho SHA-256, theo RFC 8017 §9.2 chú thích 1.
    /// </summary>
    /// <remarks>
    /// Đây là dạng DER đã tính sẵn của
    /// <c>SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }, OCTET STRING (32 byte) }</c>.
    /// Mọi thư viện mật mã đều nhúng sẵn hằng này thay vì dựng DER lúc chạy: nó không bao
    /// giờ đổi, và một trình sinh DER chỉ để ghép 19 byte là thừa.
    /// </remarks>
    private static readonly byte[] Sha256DigestInfoPrefix =
        Convert.FromHexString("3031300D060960864801650304020105000420");

    /// <summary>Độ dài khối DigestInfo hoàn chỉnh: tiền tố DER cộng 32 byte băm.</summary>
    private static int DigestInfoBytes => Sha256DigestInfoPrefix.Length + SHA256.HashSizeInBytes;

    /// <summary>
    /// Ký bản tin bằng khoá riêng.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Khi khoá nhỏ hơn <see cref="MinimumKeySizeBitsForSigning"/> bit.
    /// </exception>
    public static RsaSignatureResult Sign(string message, RsaKeyPair key)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(key);

        EnsureKeyLargeEnough(key.KeySizeBits);

        byte[] hash = ComputeHash(message);
        byte[] encoded = EncodeEncodedMessage(hash, key.CipherBlockBytes);
        BigInteger signature = BigInteger.ModPow(ToBigInteger(encoded), key.D, key.N);

        return new RsaSignatureResult(
            signature,
            Convert.ToHexString(hash),
            ToBigInteger(hash),
            Convert.ToHexString(encoded));
    }

    /// <summary>
    /// Kiểm tra chữ ký bằng khoá công khai.
    /// </summary>
    /// <remarks>
    /// Không ném ngoại lệ khi chữ ký sai — chữ ký sai là một kết quả bình thường, không
    /// phải lỗi. Chỉ ném khi tham số khoá không dùng được.
    /// <para>
    /// Phán quyết so <em>cả khối</em> <c>EM</c> chứ không so hai bản băm: đây là cách RFC
    /// 8017 §8.2.2 khuyến nghị, vì nó không cần đọc hiểu lớp đệm nên không có trình đọc
    /// nào để viết sai. Hàm bóc đệm bên dưới chỉ phục vụ hiển thị.
    /// </para>
    /// </remarks>
    public static RsaVerificationResult Verify(
        string message, BigInteger signature, BigInteger n, BigInteger e)
    {
        ArgumentNullException.ThrowIfNull(message);

        EnsureModulusUsable(n);

        byte[] expectedHash = ComputeHash(message);
        string expectedHex = Convert.ToHexString(expectedHash);

        // Chữ ký nằm ngoài [0, n) là sai cấu trúc, không cần tính tiếp.
        if (signature.Sign < 0 || signature >= n)
        {
            return new RsaVerificationResult(false, expectedHex, "(chữ ký nằm ngoài khoảng hợp lệ [0, n))");
        }

        int k = ModulusBytes(n);
        byte[] recoveredEncoded = RecoverEncodedMessage(signature, n, e, k);
        byte[] expectedEncoded = EncodeEncodedMessage(expectedHash, k);

        // Hai khối đều dài đúng k byte nên so được thẳng theo byte.
        bool isValid = recoveredEncoded.AsSpan().SequenceEqual(expectedEncoded);

        return new RsaVerificationResult(
            isValid, expectedHex, DescribeRecoveredHash(DecodeEncodedMessage(recoveredEncoded)));
    }

    /// <summary>
    /// Bóc chữ ký bằng khoá công khai và trả về bản băm nằm trong đó, dạng hex.
    /// </summary>
    /// <remarks>
    /// Đây là bước 6 của sơ đồ ký: <c>EM′ = s^e mod n</c> rồi bỏ lớp đệm. Hàm này chỉ để
    /// hiện bước trung gian, phán quyết hợp lệ vẫn do <see cref="Verify"/> đưa ra.
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// Khi <c>n</c> nhỏ hơn 2, hoặc chữ ký không nằm trong <c>[0, n)</c>.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// Khi khoá nhỏ hơn <see cref="MinimumKeySizeBitsForSigning"/> bit.
    /// </exception>
    public static string RecoverHashHex(BigInteger signature, BigInteger n, BigInteger e)
        => DescribeRecoveredHash(Decode(signature, n, e));

    /// <summary>
    /// Bóc chữ ký và trả về cả <c>EM′</c> lẫn bản băm bên trong, kèm trạng thái lớp đệm.
    /// </summary>
    /// <remarks>
    /// Guard giống <see cref="RecoverHashHex"/> — chỉ khác ở chỗ đệm sai cấu trúc thì trả
    /// về cờ chứ không ném, vì đó là chữ ký giả chứ không phải ô nhập sai.
    /// </remarks>
    public static RsaSignatureDecoding Decode(BigInteger signature, BigInteger n, BigInteger e)
    {
        EnsureModulusUsable(n);

        // Khác Verify: ở đây chữ ký ngoài [0, n) là đầu vào sai cấu trúc, không phải
        // một phán quyết "không hợp lệ" — nói thẳng ra để người dùng sửa ô nhập.
        if (signature.Sign < 0 || signature >= n)
        {
            throw new ArgumentException(
                "Chữ ký phải là số nằm trong khoảng [0, n) nên không giải mã được. "
                + "Hãy kiểm tra lại chữ ký và khoá công khai có cùng một cặp khoá hay không.",
                nameof(signature));
        }

        return DecodeEncodedMessage(RecoverEncodedMessage(signature, n, e, ModulusBytes(n)));
    }

    /// <summary>Băm bản tin bằng SHA-256 sau khi mã hoá UTF-8.</summary>
    public static byte[] ComputeHash(string message)
    {
        ArgumentNullException.ThrowIfNull(message);
        return SHA256.HashData(Encoding.UTF8.GetBytes(message));
    }

    /// <summary>
    /// Dựng khối <c>EM = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ DigestInfo</c> dài đúng <paramref name="k"/> byte.
    /// </summary>
    /// <remarks>
    /// Dùng cho cả hai chiều: bên ký dựng khối để ký, bên xác minh dựng lại khối kỳ vọng
    /// để so. Nhờ vậy hai chiều không thể lệch nhau vì một chỗ viết khác chỗ kia.
    /// </remarks>
    private static byte[] EncodeEncodedMessage(byte[] hash, int k)
    {
        if (k < DigestInfoBytes + 11)
        {
            throw new InvalidOperationException(
                $"Khoá {k} byte quá nhỏ để đệm PKCS#1 v1.5: cần ít nhất {DigestInfoBytes + 11} byte "
                + $"cho {DigestInfoBytes} byte DigestInfo, 3 byte cấu trúc và 8 byte đệm.");
        }

        int psLength = k - DigestInfoBytes - 3;
        byte[] em = new byte[k];

        em[1] = 0x01;
        em.AsSpan(2, psLength).Fill(0xFF);
        // em[0] và em[2 + psLength] vẫn là 0x00 mặc định của mảng mới.
        Sha256DigestInfoPrefix.AsSpan().CopyTo(em.AsSpan(3 + psLength));
        hash.AsSpan().CopyTo(em.AsSpan(3 + psLength + Sha256DigestInfoPrefix.Length));

        return em;
    }

    /// <summary>
    /// Đọc khối <c>EM′</c>: kiểm từng phần của lớp đệm rồi lấy 32 byte băm ở cuối.
    /// </summary>
    /// <remarks>
    /// Không ném khi cấu trúc sai — trả về cờ để giao diện còn ra được phán quyết. Hàm này
    /// nằm ngoài đường phán quyết của <see cref="Verify"/>, nên một lỗi ở đây không thể
    /// sinh ra kết luận "hợp lệ" sai.
    /// </remarks>
    private static RsaSignatureDecoding DecodeEncodedMessage(byte[] em)
    {
        string emHex = Convert.ToHexString(em);

        RsaSignatureDecoding Reject(string problem)
            => new(emHex, string.Empty, false, $"(EM′ sai cấu trúc PKCS#1 v1.5: {problem})");

        if (em.Length < DigestInfoBytes + 11)
        {
            return Reject($"chỉ dài {em.Length} byte, cần ít nhất {DigestInfoBytes + 11} byte");
        }

        if (em[0] != 0x00 || em[1] != 0x01)
        {
            return Reject($"hai byte đầu là {em[0]:X2} {em[1]:X2}, phải là 00 01");
        }

        int index = 2;
        while (index < em.Length && em[index] == 0xFF)
        {
            index++;
        }

        int psLength = index - 2;
        if (psLength < 8)
        {
            return Reject($"phần đệm 0xFF chỉ dài {psLength} byte, chuẩn đòi ít nhất 8 byte");
        }

        if (index >= em.Length || em[index] != 0x00)
        {
            return Reject("thiếu byte 00 phân cách giữa phần đệm và DigestInfo");
        }

        index++;
        if (em.Length - index != DigestInfoBytes)
        {
            return Reject($"phần DigestInfo dài {em.Length - index} byte, phải đúng {DigestInfoBytes} byte");
        }

        if (!em.AsSpan(index, Sha256DigestInfoPrefix.Length).SequenceEqual(Sha256DigestInfoPrefix))
        {
            return Reject("mã DER trong DigestInfo không phải của SHA-256");
        }

        string hashHex = Convert.ToHexString(em.AsSpan(index + Sha256DigestInfoPrefix.Length));
        return new RsaSignatureDecoding(emHex, hashHex, true, string.Empty);
    }

    /// <summary>Tính <c>EM′ = s^e mod n</c> và dồn về đúng <paramref name="k"/> byte.</summary>
    private static byte[] RecoverEncodedMessage(BigInteger signature, BigInteger n, BigInteger e, int k)
        => ToFixedWidthBytes(BigInteger.ModPow(signature, e, n), k);

    /// <summary>Câu chữ để hiện trong ô bản băm lấy lại từ chữ ký.</summary>
    private static string DescribeRecoveredHash(RsaSignatureDecoding decoding)
        => decoding.PaddingValid ? decoding.HashHex : decoding.PaddingProblem;

    /// <summary>
    /// Đọc mảng byte thành số nguyên <em>không dấu</em>, big-endian.
    /// </summary>
    /// <remarks>
    /// Bắt buộc phải là <c>isUnsigned: true</c>: byte đầu từ <c>0x80</c> trở lên sẽ thành
    /// số âm nếu đọc có dấu, và mọi phép modulo sau đó sai theo.
    /// </remarks>
    private static BigInteger ToBigInteger(byte[] bytes)
        => new(bytes, isUnsigned: true, isBigEndian: true);

    /// <summary>
    /// Ghi số nguyên thành đúng <paramref name="width"/> byte big-endian, đệm 0x00 ở đầu.
    /// </summary>
    /// <remarks>
    /// <c>BigInteger.ToByteArray</c> cắt hết byte 0x00 dẫn đầu, mà <c>EM</c> luôn bắt đầu
    /// bằng 0x00 nên nếu dùng thẳng thì khối bị ngắn đi và không so được với khối kỳ vọng.
    /// </remarks>
    private static byte[] ToFixedWidthBytes(BigInteger value, int width)
    {
        byte[] minimal = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (minimal.Length == width)
        {
            return minimal;
        }

        byte[] padded = new byte[width];
        minimal.AsSpan().CopyTo(padded.AsSpan(width - minimal.Length));
        return padded;
    }

    /// <summary>Số byte của modulus, tức <c>k</c> trong RFC 8017.</summary>
    private static int ModulusBytes(BigInteger n) => (int)((n.GetBitLength() + 7) / 8);

    private static void EnsureModulusUsable(BigInteger n)
    {
        if (n < 2)
        {
            throw new ArgumentException($"Modulus n phải lớn hơn 1, nhận được {n}.", nameof(n));
        }

        EnsureKeyLargeEnough((int)n.GetBitLength());
    }

    private static void EnsureKeyLargeEnough(int keySizeBits)
    {
        if (keySizeBits < MinimumKeySizeBitsForSigning)
        {
            throw new InvalidOperationException(
                $"Khoá {keySizeBits} bit quá nhỏ để ký. Giá trị băm SHA-256 sau khi đệm PKCS#1 v1.5 "
                + $"là số {DigestInfoBytes * 8} bit và bắt buộc phải nhỏ hơn n, nên cần khoá ít nhất "
                + $"{MinimumKeySizeBitsForSigning} bit. "
                + "Hãy chuyển sang chế độ tự động và sinh khoá 512 bit trở lên.");
        }
    }
}
