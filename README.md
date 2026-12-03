# RSA, Playfair, DES & AES

App desktop Windows minh hoạ bốn thuật toán mã hoá: RSA (khoá công khai), Playfair (mã cổ điển
theo cặp ký tự), DES và AES (mã khối đối xứng).

Phần lớn bản minh hoạ chỉ hiện input và output, nên người xem không biết các con số ở giữa từ đâu
ra, cũng không thấy thuật toán yếu ở chỗ nào. App này hiện từng bước biến đổi và ghi rõ giới hạn
của từng thuật toán ngay trên màn hình.

![Trang chủ](docs/images/01-home.png)

## RSA

### 1. Sinh khoá

Chọn Auto (512 / 1024 / 2048 bit) hoặc Manual (`p`, `q`, `e`, mặc định 61, 53, 17). Bộ mặc định
là bộ số nhỏ kinh điển, đủ nhỏ để soi từng bước. Auto chạy async, có thanh tiến trình và huỷ được,
vì sinh khoá 2048 bit mất từ 5 đến 20 giây.

Sáu ô giá trị hiện đủ `p`, `q`, `n`, `φ(n)`, `e`, `d`, không ẩn số nào.

![Sinh khoá RSA](docs/images/02-rsa-key.png)

### 2. Mã hoá / giải mã

Văn bản được đổi sang byte UTF-8, cắt thành các block nhỏ hơn `n`, rồi mã hoá từng block bằng
`c = mᵉ mod n`. Bảng vết liệt kê từng block. Chọn một block sẽ thấy các bước square-and-multiply
của phép luỹ thừa modulo đó.

![Mã hoá RSA](docs/images/03-rsa-encrypt.png)

Bản mã nằm trong một container tự định nghĩa, xuất ra Base64:

```
[4 byte độ dài bản rõ, big-endian][block bản mã, mỗi block cố định CipherBlockBytes byte]
```

4 byte header giữ độ dài thật của bản rõ nên block cuối không cần padding. Ô "xem bản mã dưới
dạng" đổi được giữa Base64, hex và thập phân, nhưng chỉ Base64 giải mã lại được. Hai dạng còn lại
chỉ để xem.

### 3. Chữ ký số

Tab này chia hai cột. Cột trái là bên gửi, giữ khoá riêng. Cột phải là bên nhận, chỉ có tài liệu,
chữ ký và khoá công khai.

Cột phải không đọc khoá đang nằm trong bộ nhớ, kể cả khi khoá đó đang mở ở tab 1. Nó chỉ lấy `n`,
`e` từ ô nhập hoặc từ `publickey.txt`. Nếu đọc khoá trong bộ nhớ thì demo chỉ chứng minh được một
máy tự ký rồi tự kiểm lại chính mình, và chữ ký số không sinh ra để giải quyết chuyện đó.

![Chữ ký số](docs/images/04-rsa-signature.png)

Bên gửi tính `SHA-256(thông điệp)` rồi ký `s = Hᵈ mod n`. Bên nhận băm lại dữ liệu nhận được, tính
`H′ = sᵉ mod n` và so `H` với `H′`. Ba bước này có nút bấm riêng để xem kết quả từng bước, còn kết
luận hợp lệ hay không vẫn do `Core.RsaSignature.Verify` đưa ra. Hàm này so trên số nguyên, không
so hai chuỗi hex đang hiện trên màn hình.

Ba file trao đổi là `filedulieu.signed` (tài liệu, UTF-8 không BOM), `chukyso.txt` (chữ ký, số
thập phân) và `publickey.txt` (`n` và `e` có nhãn). Khoá riêng không bao giờ được ghi vào ba file
này.

Muốn xem xác minh thất bại thì sửa một ký tự trong ô dữ liệu bên phải. Kết quả băm cũ sẽ bị xoá;
băm lại rồi xác minh sẽ ra KHÔNG HỢP LỆ.

## Playfair

### 1. Ma trận

Khoá sinh ra ma trận 5×5 (gộp I/J) hoặc 6×6 (thêm chữ số). Khi đổi khoá hoặc đổi biến thể, app
dựng lại ma trận và xoá kết quả cũ, vì kết quả đó tính bằng ma trận cũ.

![Ma trận Playfair](docs/images/05-playfair-matrix.png)

### 2. Mã hoá và giải mã

Tab chia hai làn cạnh nhau, mã hoá bên trái và giải mã bên phải. Mã hoá xong, bản mã tự chuyển
sang ô nhập của làn giải mã nên không cần nút chuyển tay. Lỗi cũng hiện theo làn: bản mã lẻ ký tự
chỉ làm đỏ làn giải mã.

Hai làn dùng chung một bảng vết, vì bảng vết chỉ có nghĩa khi đặt cạnh ma trận sinh ra nó và hai
chiều dùng cùng một ma trận. Chọn một cặp thì các ô của cặp đó sáng lên trên ma trận, kèm câu giải
thích quy tắc đã áp dụng.

![Mã hoá Playfair](docs/images/06-playfair-encrypt.png)

Giải mã chỉ lấy lại được văn bản đã chuẩn hoá và đã đệm, không lấy lại được bản rõ gốc (`HELLO`
mã thành `CFSUPM`, giải mã ra `HELXLO`). Băng cảnh báo ghi rõ phần bị mất: đã bỏ bao nhiêu ký tự,
có gộp I/J không, đã chèn bao nhiêu ký tự đệm. App chỉ đoán vị trí ký tự đệm và không xoá hộ, vì
không có cách phân biệt chữ `X` thật với chữ `X` do máy chèn.

## DES

### 1. Khoá & Khoá con

Khoá 64 bit (8 byte) nhập ở dạng Hex (16 ký tự) hoặc chuỗi UTF-8 (đúng 8 byte). Cũng có thể sinh
khoá ngẫu nhiên hoặc lưu/tải `deskey.txt`. Lưới bit 8×8 tô màu riêng cột thứ 8 (vị trí `8, 16, …,
64`). Đó là 8 bit kiểm tra chẵn lẻ mà hoán vị `PC-1` bỏ đi, còn lại 56 bit hiệu dụng `C₀ ‖ D₀`.
Từ đó app sinh 16 khoá con 48 bit (`K₁..K₁₆`) bằng dịch vòng trái và `PC-2`. Nếu khoá thuộc nhóm
khoá yếu (16 khoá con giống nhau), app hiện cảnh báo.

### 2. Mã hoá và giải mã

Tab này cũng chia hai làn, mã hoá bên trái và giải mã bên phải. Văn bản UTF-8 được đệm PKCS#7 lên
bội số của 8 byte, rồi mã hoá từng khối 64 bit độc lập (ECB). Bản mã hiện dạng Base64 hoặc Hex và
tự chuyển sang làn giải mã. Nếu bản rõ có các khối 8 byte trùng nhau, băng cảnh báo vàng chỉ ra
rằng ở chế độ ECB, khối rõ giống nhau luôn cho khối mã giống nhau.

Chọn một khối 64 bit trong bảng vết để xem `IP (L₀, R₀)`, 16 vòng Feistel và `Pre-output
(R₁₆‖L₁₆) → IP⁻¹`. Chọn tiếp một vòng để xem hàm `f(Rᵢ₋₁, Kᵢ)` của vòng đó: mở rộng `E` lên 48
bit, XOR với khoá con, tra 8 hộp `S₁..S₈` (`6 bit → dòng, cột → 4 bit`) rồi hoán vị `P`. Mỗi bước
có câu giải thích kèm theo.

## AES

### 1. Khoá & Mở rộng khoá

App hỗ trợ cả ba cỡ khoá chuẩn: AES-128 (10 vòng, 11 khoá vòng), AES-192 (12 vòng, 13 khoá vòng)
và AES-256 (14 vòng, 15 khoá vòng). Khoá nhập dạng Hex hoặc chuỗi UTF-8, sinh ngẫu nhiên, hoặc
lưu/tải `aeskey.txt`. Bảng `KeyExpansion` liệt kê mọi khoá vòng. Chọn một dòng thì app vẽ khoá
vòng đó thành ma trận 4×4 byte (xếp theo cột), kèm công thức dẫn xuất từng từ `w[i]` (`RotWord`,
`SubWord`, `Rcon`).

### 2. Mã hoá và giải mã

Tab này chia hai làn giống DES. Văn bản UTF-8 được đệm PKCS#7 lên bội số của 16 byte, mã hoá
từng khối 128 bit độc lập (ECB), xuất ra Base64 hoặc Hex, và có cảnh báo khi có khối trùng.

Chọn một khối 128 bit để xem danh sách vòng `0..Nr`. Chọn một vòng để xem ma trận trạng thái
`State 4×4` sau từng phép biến đổi: `Đầu vòng → SubBytes → ShiftRows → MixColumns → ⊕ Khoá vòng →
Cuối vòng`. Vòng cuối `Nr` không có `MixColumns`. Khi xem vết giải mã, thứ tự đổi thành
`InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns`.

## Kiến trúc

```
Core/                 Toán học thuần. Không tham chiếu WPF. Đây là ràng buộc cứng.
Core/Key_Generation/  Sinh nguyên tố, dẫn xuất khoá RSA, lưu/tải file khoá.
Core/Rsa/             Hai phép RSA (mã hoá, chữ ký) và các record dùng chung.
Core/Playfair/        Ma trận chữ, chia cặp, ba quy tắc, vết từng cặp.
Core/Symmetric/       Đệm/bỏ đệm PKCS#7, phân tích khoá và lưu/tải file khoá đối xứng.
Core/Des/             Bảng chuẩn FIPS 46-3, lịch 16 khoá con, mạng Feistel 16 vòng và vết S-box.
Core/Aes/             Trường GF(2⁸), bảng S-box/Rcon, KeyExpansion 128/192/256 và State 4×4.
UI/Common/            Hạ tầng MVVM + thứ phụ thuộc WPF (hộp thoại file, converter).
UI/ViewModels/        Trạng thái và lệnh của từng màn hình.
UI/Views/             XAML.
UI/Theme/             Design system tự viết (Palette.xaml, Controls.xaml).
```
