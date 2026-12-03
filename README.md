# RSA, Playfair, DES & AES

Ứng dụng desktop Windows (WPF, .NET 10) minh hoạ bốn thuật toán mã hoá: RSA, Playfair, DES và AES. App hiển thị từng bước tính trung gian ngay trên màn hình và ghi rõ các giới hạn hoặc phần dữ liệu bị thay đổi của từng thuật toán.

![Trang chủ](docs/images/01-home.png)

## RSA

### 1. Sinh khoá

Bạn có thể để app tự sinh cặp khoá (512, 1024 hoặc 2048 bit) hoặc tự nhập `p`, `q`, `e` (mặc định là bộ số nhỏ 61, 53, 17 để dễ theo dõi phép tính). Chế độ tự động chạy bất đồng bộ kèm thanh tiến trình và nút huỷ vì sinh khoá 2048 bit thường mất vài giây đến khoảng 20 giây. Sau khi sinh, cả sáu giá trị `p`, `q`, `n`, `φ(n)`, `e`, `d` đều hiện đầy đủ.

![Sinh khoá RSA](docs/images/02-rsa-key.png)

### 2. Mã hoá và giải mã

Văn bản được chuyển sang byte UTF-8, chia thành các block nhỏ hơn `n`, rồi mã hoá từng block theo công thức `c = mᵉ mod n`. Bảng vết liệt kê toàn bộ danh sách block; bấm vào một block sẽ hiện từng bước nhân và bình phương (square-and-multiply) của phép luỹ thừa modulo đó.

![Mã hoá RSA](docs/images/03-rsa-encrypt.png)

Bản mã được gói trong một định dạng tự định nghĩa rồi xuất ra Base64:

```text
[4 byte độ dài bản rõ, big-endian][các block bản mã, mỗi block dài CipherBlockBytes byte]
```

Nhờ 4 byte đầu lưu độ dài gốc của bản rõ, block cuối không cần cơ chế padding phức tạp. Bạn có thể chuyển đổi qua lại để xem bản mã dưới dạng Base64, hex hoặc thập phân, nhưng khi giải mã thì cần dùng chuỗi Base64.

### 3. Chữ ký số

Màn hình chữ ký số chia làm hai cột: bên trái là người gửi giữ khoá riêng, bên phải là người nhận chỉ cầm tài liệu, chữ ký và khoá công khai. Cột bên phải tách biệt hoàn toàn và không lấy khoá đang mở ở tab sinh khoá; nó chỉ nhận `n` và `e` từ ô nhập liệu hoặc đọc từ file `publickey.txt`.

![Chữ ký số](docs/images/04-rsa-signature.png)

Quy trình ký và xác minh dùng chuẩn PKCS#1 v1.5 (`EMSA-PKCS1-v1_5`):

1. Bên gửi băm văn bản bằng `SHA-256` để ra `H`, bọc vào khối đệm `EM = 00 ‖ 01 ‖ FF…FF ‖ 00 ‖ DigestInfo(SHA-256) ‖ H` có độ dài bằng số byte của `n`, rồi ký bằng khoá riêng: `s = EMᵈ mod n`.
2. Bên nhận băm lại dữ liệu nhận được, giải mã chữ ký thành `EM′ = sᵉ mod n`, rồi bóc lớp đệm để đối chiếu.

Các bước băm, giải mã chữ ký và xác minh đều có nút bấm riêng để kiểm tra từng chặng, kèm hai ô hiển thị `EM` và `EM′`. Phán quyết cuối cùng do `Core.RsaSignature.Verify` tính trực tiếp trên toàn bộ khối `EM` dựng lại từ dữ liệu nhận được; nếu cấu trúc đệm sai, app báo không hợp lệ.

Ba file dùng để trao đổi gồm `filedulieu.signed` (nội dung văn bản UTF-8 không BOM), `chukyso.txt` (chữ ký dạng số thập phân) và `publickey.txt` (chứa `n` và `e`), hoàn toàn không lưu khoá riêng. Để thử trường hợp chữ ký hỏng, chỉ cần sửa một ký tự ở ô dữ liệu bên cột nhận rồi băm và xác minh lại.

## Playfair

### 1. Ma trận

Từ khoá nhập vào, app dựng ma trận 5×5 (gộp `I` và `J` vào một ô) hoặc 6×6 (chứa đủ `A–Z` và `0–9`). Mỗi khi bạn đổi khoá hoặc đổi loại ma trận, kết quả cũ được xoá đi để tránh hiển thị nhầm với ma trận mới.

![Ma trận Playfair](docs/images/05-playfair-matrix.png)

### 2. Mã hoá và giải mã

Giao diện gồm hai cột mã hoá và giải mã đặt cạnh nhau. Khi mã hoá xong, chuỗi kết quả tự điền sang ô nhập của cột giải mã để tiện kiểm tra ngay. Thông báo lỗi cũng gắn theo từng cột, chẳng hạn bản mã lẻ ký tự sẽ chỉ báo ở bên giải mã.

Cả hai chiều dùng chung một bảng vết đặt ngay cạnh ma trận. Khi chọn một cặp ký tự trong bảng, hai ô tương ứng trên ma trận sẽ sáng lên cùng câu giải thích quy tắc đã áp dụng (cùng hàng, cùng cột hay hình chữ nhật).

![Mã hoá Playfair](docs/images/06-playfair-encrypt.png)

Vì Playfair chuẩn hoá chữ cái và chèn thêm ký tự đệm khi hai chữ giống nhau đứng cạnh nhau, bản giải mã chỉ trả về chuỗi đã qua xử lý chứ không khôi phục y nguyên văn bản đầu (`HELLO` mã hoá thành `CFSUPM`, giải mã ra `HELXLO`). Thanh cảnh báo trên màn hình thống kê rõ số ký tự bị loại, việc gộp `I/J` và số ký tự đệm đã chèn. App chỉ đánh dấu vị trí nghi là ký tự đệm để người xem tự nhận biết vì không phân biệt được chữ `X` gốc với chữ `X` do thuật toán chèn thêm.

## DES

### 1. Khoá và sinh 16 khoá con

DES nhận khoá 64 bit (8 byte) ở dạng Hex (16 ký tự) hoặc chuỗi UTF-8 (đúng 8 byte), có nút sinh ngẫu nhiên và lưu/tải qua file `deskey.txt`. Trên lưới bit 8×8, cột thứ 8 (các bit ở vị trí `8, 16, …, 64`) được tô màu riêng để chỉ ra 8 bit kiểm tra chẵn lẻ bị hoán vị `PC-1` loại bỏ, chỉ giữ lại 56 bit hiệu dụng `C₀ ‖ D₀`.

Từ cặp 28 bit này, thuật toán thực hiện dịch vòng trái qua từng vòng rồi đi qua `PC-2` để tạo 16 khoá con 48 bit (`K₁..K₁₆`). Nếu bạn nhập vào một khoá thuộc nhóm khoá yếu (khiến cả 16 khoá con giống hệt nhau), app sẽ hiện cảnh báo ngay dưới ô nhập.

![Khoá DES và lưới 64 bit](docs/images/07-des-key.png)

### 2. Mã hoá, giải mã và vết Feistel

Văn bản UTF-8 được đệm theo chuẩn PKCS#7 cho tròn bội số của 8 byte rồi mã hoá từng khối 64 bit độc lập theo chế độ ECB. Bản mã xuất ra dạng Base64 hoặc Hex (có thể lưu/tải qua `banma-des.txt`) và tự chuyển sang làn giải mã bên cạnh. Khi dữ liệu đầu vào có hai khối 8 byte giống nhau, app hiện cảnh báo màu vàng cho thấy nhược điểm của ECB: hai khối rõ giống nhau luôn cho ra hai khối mã giống nhau.

![Mã hoá và giải mã DES](docs/images/08-des-encrypt.png)

Khi bấm vào một khối 64 bit trong bảng vết, app mở ra toàn bộ quá trình xử lý của khối đó: hoán vị đầu `IP (L₀, R₀)`, 16 vòng Feistel và bước hoán vị cuối `Pre-output (R₁₆‖L₁₆) → IP⁻¹`. Chọn tiếp một vòng bất kỳ sẽ xem được chi tiết hàm `f(Rᵢ₋₁, Kᵢ)` gồm bước mở rộng `E` từ 32 lên 48 bit, XOR với khoá con `Kᵢ`, tra cứu 8 hộp `S₁..S₈` và hoán vị `P`, kèm lời giải thích cho từng phép biến đổi.

![Vết 16 vòng Feistel của DES](docs/images/09-des-trace.png)

## AES

### 1. Khoá và mở rộng khoá

App hỗ trợ đủ ba độ dài khoá chuẩn: AES-128 (10 vòng, 11 khoá vòng), AES-192 (12 vòng, 13 khoá vòng) và AES-256 (14 vòng, 15 khoá vòng). Người dùng có thể nhập Hex hoặc chuỗi UTF-8, sinh khoá ngẫu nhiên hoặc lưu/nạp file `aeskey.txt` (file này có kiểm tra nhãn thuật toán để tránh nạp nhầm khoá DES).

Bảng `KeyExpansion` liệt kê toàn bộ khoá vòng sinh ra. Khi chọn một khoá vòng, giao diện vẽ lại khoá đó dưới dạng ma trận 4×4 byte xếp theo cột và hiển thị công thức dẫn xuất từng từ `w[i]` qua `RotWord`, `SubWord` và `Rcon`.

![Khoá AES và KeyExpansion](docs/images/10-aes-key.png)

### 2. Mã hoá, giải mã và ma trận State 4×4

Tương tự DES, văn bản UTF-8 được đệm PKCS#7 lên bội số của 16 byte, mã hoá từng khối 128 bit độc lập (ECB), xuất Base64 hoặc Hex (lưu/tải qua `banma-aes.txt`) và cảnh báo nếu có các khối 16 byte lặp lại.

![Mã hoá và giải mã AES](docs/images/11-aes-encrypt.png)

Chọn một khối trong bảng vết sẽ hiện danh sách các vòng từ `0` đến `Nr`. Bấm vào từng vòng để xem dãy ma trận `State 4×4` biến đổi liên tiếp qua các bước `Đầu vòng → SubBytes → ShiftRows → MixColumns → ⊕ Khoá vòng → Cuối vòng` (riêng vòng cuối `Nr` bỏ qua `MixColumns`). Ở chiều giải mã, bảng vết đảo lại theo đúng thứ tự nghịch `InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns`.

![Vết ma trận State 4×4 của AES](docs/images/12-aes-trace.png)

## Kiến trúc

```text
Core/                 Xử lý toán học thuần, không tham chiếu WPF.
Core/Key_Generation/  Sinh số nguyên tố, tạo khoá RSA, đọc/ghi file khoá RSA.
Core/Rsa/             Mã hoá RSA, ký/xác minh PKCS#1 v1.5 và các record kết quả.
Core/Playfair/        Ma trận 5×5 / 6×6, chuẩn hoá văn bản, tách cặp và vết quy tắc.
Core/Symmetric/       Đệm/bỏ đệm PKCS#7, kiểm tra đầu vào và đọc/ghi file khoá đối xứng.
Core/Des/             Bảng chuẩn FIPS 46-3, sinh 16 khoá con, 16 vòng Feistel và vết S-box.
Core/Aes/             Trường GF(2⁸), bảng S-box/Rcon, KeyExpansion 128/192/256 và State 4×4.
UI/Common/            Lớp nền MVVM và các helper phụ thuộc WPF (hộp thoại file, converter).
UI/ViewModels/        Trạng thái và lệnh cho từng màn hình.
UI/Views/             Giao diện XAML.
UI/Theme/             Bảng màu và style tự định nghĩa (Palette.xaml, Controls.xaml).
```
