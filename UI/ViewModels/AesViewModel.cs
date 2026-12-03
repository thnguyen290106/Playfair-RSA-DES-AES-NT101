using System.Collections.ObjectModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using RSA_Playfair_NT101.Core;
using RSA_Playfair_NT101.UI.Common;

namespace RSA_Playfair_NT101.UI.ViewModels;

/// <summary>Một ma trận 4×4 byte (trạng thái State hoặc khoá vòng) hiển thị trên giao diện AES.</summary>
public sealed record AesMatrixStage(
    string Title,
    string Subtitle,
    IReadOnlyList<string> Cells,
    bool IsKeyMatrix);

/// <summary>
/// ViewModel cho màn hình AES: mở rộng khoá AES-128 / 192 / 256 thành 11 / 13 / 15 khoá vòng,
/// mã hoá/giải mã hai làn (ECB + PKCS#7) và hiển thị dãy ma trận trạng thái <c>State 4×4</c>
/// qua từng bước của từng vòng.
/// </summary>
public sealed class AesViewModel : ViewModelBase
{
    private const string DefaultHex128 = "2B7E151628AED2A6ABF7158809CF4F3C";
    private const string DefaultHex192 = "8E73B0F7DA0E6452C810F32B809079E562F8EAD2522C6B7B";
    private const string DefaultHex256 = "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4";
    private const string KeyFileName = "aeskey.txt";
    private const string CipherFileName = "banma-aes.txt";

    private int _keySizeBits = 128;
    private SymmetricKeyFormat _keyFormat = SymmetricKeyFormat.Hex;
    private string _keyInput = DefaultHex128;
    private AesKeyScheduleResult? _keySchedule;
    private AesRoundKeyInfo? _selectedRoundKey;
    private string _keyError = string.Empty;
    private string _keyStatus = string.Empty;

    private string _encryptInput = "Xin chào!";
    private string _decryptInput = string.Empty;
    private SymmetricCipherDisplayFormat _cipherDisplayFormat = SymmetricCipherDisplayFormat.Base64;
    private AesOperationResult? _encryptResult;
    private AesOperationResult? _decryptResult;
    private AesBlockTrace? _selectedBlock;
    private AesRoundTrace? _selectedRound;
    private string _traceDirection = string.Empty;
    private string _encryptError = string.Empty;
    private string _decryptError = string.Empty;
    private string _status = string.Empty;

    public AesViewModel()
    {
        GenerateRandomKeyCommand = new RelayCommand(GenerateRandomKey);
        SaveKeyFileCommand = new RelayCommand(SaveKeyFile);
        LoadKeyFileCommand = new RelayCommand(LoadKeyFile);

        LoadPlainTextFileCommand = new RelayCommand(LoadPlainTextFile);
        EncryptCommand = new RelayCommand(() => Run(encrypting: true));
        SaveCipherFileCommand = new RelayCommand(SaveCipherFile);
        CopyEncryptOutputCommand = new RelayCommand(
            () => CopyOutput(encrypting: true), () => EncryptOutputBase64.Length > 0);

        LoadCipherFileCommand = new RelayCommand(LoadCipherFile);
        DecryptCommand = new RelayCommand(() => Run(encrypting: false));
        CopyDecryptOutputCommand = new RelayCommand(
            () => CopyOutput(encrypting: false), () => DecryptOutput.Length > 0);

        RebuildKeySchedule();
    }

    public ICommand GenerateRandomKeyCommand { get; }
    public ICommand SaveKeyFileCommand { get; }
    public ICommand LoadKeyFileCommand { get; }

    public ICommand LoadPlainTextFileCommand { get; }
    public ICommand EncryptCommand { get; }
    public ICommand SaveCipherFileCommand { get; }
    public ICommand CopyEncryptOutputCommand { get; }

    public ICommand LoadCipherFileCommand { get; }
    public ICommand DecryptCommand { get; }
    public ICommand CopyDecryptOutputCommand { get; }

    /// <summary>11 / 13 / 15 khoá vòng sinh từ khoá hiện tại.</summary>
    public ObservableCollection<AesRoundKeyInfo> RoundKeys { get; } = [];

    /// <summary>16 ô hex xếp theo hàng của khoá vòng đang chọn ở tab 1.</summary>
    public ObservableCollection<string> SelectedRoundKeyCells { get; } = [];

    /// <summary>4 từ w[4r..4r+3] kèm công thức dẫn xuất của khoá vòng đang chọn ở tab 1.</summary>
    public ObservableCollection<AesWordTrace> SelectedRoundKeyWords { get; } = [];

    /// <summary>Danh sách vết từng khối 128-bit của lần chạy gần nhất.</summary>
    public ObservableCollection<AesBlockTrace> BlockTraces { get; } = [];

    /// <summary>Các vòng 0..Nr của khối đang chọn.</summary>
    public ObservableCollection<AesRoundTrace> RoundTraces { get; } = [];

    /// <summary>Dãy các ma trận 4×4 byte biểu diễn từng phép biến đổi trong vòng đang chọn.</summary>
    public ObservableCollection<AesMatrixStage> SelectedRoundStages { get; } = [];

    // ================================================================ Tab Khoá

    public int KeySizeBits
    {
        get => _keySizeBits;
        set
        {
            if (SetProperty(ref _keySizeBits, value))
            {
                // Nếu người dùng vẫn đang dùng một trong 3 khoá mẫu Hex mặc định, tự chuyển sang
                // khoá mẫu đúng độ dài mới để bấm đổi 128 ↔ 192 ↔ 256 xem được bảng khoá vòng ngay.
                if (_keyFormat == SymmetricKeyFormat.Hex && IsDefaultSampleHex(_keyInput))
                {
                    _keyInput = DefaultHexFor(value);
                    OnPropertyChanged(nameof(KeyInput));
                }

                OnPropertyChanged(nameof(KeyInputHint));
                RebuildKeySchedule();
            }
        }
    }

    public SymmetricKeyFormat KeyFormat
    {
        get => _keyFormat;
        set
        {
            if (SetProperty(ref _keyFormat, value))
            {
                OnPropertyChanged(nameof(KeyInputHint));
                RebuildKeySchedule();
            }
        }
    }

    public string KeyInput
    {
        get => _keyInput;
        set
        {
            if (SetProperty(ref _keyInput, value))
            {
                RebuildKeySchedule();
            }
        }
    }

    public string KeyInputHint
    {
        get
        {
            int bytes = _keySizeBits / 8;
            return _keyFormat == SymmetricKeyFormat.Hex
                ? $"Nhập đúng {bytes * 2} ký tự thập lục phân ({_keySizeBits} bit = {bytes} byte, cho phép chèn khoảng trắng)."
                : $"Nhập đúng {bytes} byte UTF-8 ({_keySizeBits} bit). Lưu ý chữ tiếng Việt có dấu chiếm 2 hoặc 3 byte.";
        }
    }

    public AesKeyScheduleResult? KeySchedule
    {
        get => _keySchedule;
        private set
        {
            if (SetProperty(ref _keySchedule, value))
            {
                OnPropertyChanged(nameof(HasValidKey));
                OnPropertyChanged(nameof(KeyNotes));
            }
        }
    }

    public bool HasValidKey => _keySchedule is not null;

    public string KeyNotes => _keySchedule is null
        ? $"Khoá AES-{_keySizeBits} hiện chưa hợp lệ. Hãy nhập đủ {_keySizeBits / 8} byte hoặc bấm \"Sinh khoá ngẫu nhiên\"."
        : $"AES-{_keySchedule.KeySizeBits}: khoá gốc gồm {_keySchedule.Nk} cột 4 byte ({_keySchedule.KeySizeBits} bit), mở rộng "
            + $"thành {_keySchedule.RoundKeys.Count} khoá vòng 128 bit (vòng 0 đến vòng {_keySchedule.Nr}) cho {_keySchedule.Nr} vòng biến đổi. "
            + "Mỗi khối 16 byte được xếp vào ma trận trạng thái 4×4 theo cột (column-major).";

    public AesRoundKeyInfo? SelectedRoundKey
    {
        get => _selectedRoundKey;
        set
        {
            if (SetProperty(ref _selectedRoundKey, value))
            {
                RefreshSelectedRoundKeyMatrix();
            }
        }
    }

    public string SelectedRoundKeyTitle => _selectedRoundKey is null
        ? string.Empty
        : $"Ma trận 4×4 của khoá {_selectedRoundKey.RoundLabel} (K{_selectedRoundKey.Round})";

    public string KeyError
    {
        get => _keyError;
        private set => SetProperty(ref _keyError, value);
    }

    public string KeyStatus
    {
        get => _keyStatus;
        private set
        {
            SetProperty(ref _keyStatus, value);
            Notifier.Info(value);
        }
    }

    // ================================================================ Tab Mã hoá

    public string EncryptInput
    {
        get => _encryptInput;
        set => SetProperty(ref _encryptInput, value);
    }

    public string DecryptInput
    {
        get => _decryptInput;
        set => SetProperty(ref _decryptInput, value);
    }

    public SymmetricCipherDisplayFormat CipherDisplayFormat
    {
        get => _cipherDisplayFormat;
        set
        {
            if (SetProperty(ref _cipherDisplayFormat, value))
            {
                OnPropertyChanged(nameof(EncryptOutputView));
            }
        }
    }

    public string EncryptPaddedHex => _encryptResult is null
        ? string.Empty
        : SymmetricKeyParser.FormatHexSpaced(_encryptResult.PaddedOrRawBlocks);

    public string EncryptOutputBase64 => _encryptResult?.OutputText ?? string.Empty;

    public string EncryptOutputView => _encryptResult is null
        ? string.Empty
        : _cipherDisplayFormat == SymmetricCipherDisplayFormat.Base64
            ? _encryptResult.OutputText
            : SymmetricKeyParser.FormatHexSpaced(_encryptResult.OutputBytes);

    public string EncryptWarning => _encryptResult?.WarningText ?? string.Empty;

    public string DecryptPaddedHex => _decryptResult is null
        ? string.Empty
        : SymmetricKeyParser.FormatHexSpaced(_decryptResult.PaddedOrRawBlocks);

    public string DecryptOutput => _decryptResult?.OutputText ?? string.Empty;

    public string DecryptWarning => _decryptResult?.WarningText ?? string.Empty;

    public string EncryptError
    {
        get => _encryptError;
        private set
        {
            SetProperty(ref _encryptError, value);
            Notifier.Error(value);
        }
    }

    public string DecryptError
    {
        get => _decryptError;
        private set
        {
            SetProperty(ref _decryptError, value);
            Notifier.Error(value);
        }
    }

    public string Status
    {
        get => _status;
        private set
        {
            SetProperty(ref _status, value);
            Notifier.Info(value);
        }
    }

    public string TraceTitle => _traceDirection.Length == 0
        ? "Vết từng khối 128 bit và ma trận trạng thái State 4×4"
        : $"Vết từng khối 128 bit (lần {_traceDirection} gần nhất)";

    public AesBlockTrace? SelectedBlock
    {
        get => _selectedBlock;
        set
        {
            if (SetProperty(ref _selectedBlock, value))
            {
                RefreshRoundTraces();
            }
        }
    }

    public AesRoundTrace? SelectedRound
    {
        get => _selectedRound;
        set
        {
            if (SetProperty(ref _selectedRound, value))
            {
                RefreshSelectedRoundStages();
                OnPropertyChanged(nameof(RoundExplanation));
            }
        }
    }

    /// <summary>Câu giải thích bằng lời các phép biến đổi áp dụng ở vòng AES đang chọn.</summary>
    public string RoundExplanation
    {
        get
        {
            if (_selectedRound is null || _selectedBlock is null || _keySchedule is null)
            {
                return string.Empty;
            }

            AesRoundTrace r = _selectedRound;
            int totalRounds = _keySchedule.Nr;

            if (r.Round == 0)
            {
                return $"Khối {_selectedBlock.BlockIndex}, Vòng 0 (khởi tạo) chỉ có AddRoundKey: "
                    + $"XOR 16 byte đầu vào với khoá vòng {r.RoundKeyLabel} để ra ma trận trạng thái cho vòng 1.";
            }

            if (!r.IsDecrypt)
            {
                return r.Round < totalRounds
                    ? $"Khối {_selectedBlock.BlockIndex}, Vòng {r.Round}/{totalRounds} (vòng chính) có đủ 4 bước: "
                        + $"SubBytes (tra S-box trên GF(2⁸)) → ShiftRows (dịch trái 0/1/2/3 cột) → MixColumns (nhân cột với c(x) = 3x³+x²+x+2) → AddRoundKey (XOR với {r.RoundKeyLabel})."
                    : $"Khối {_selectedBlock.BlockIndex}, Vòng {r.Round}/{totalRounds} (vòng cuối): SubBytes → ShiftRows → AddRoundKey (XOR với {r.RoundKeyLabel}). "
                        + "Vòng cuối bỏ MixColumns: phép trộn cột là tuyến tính, và sau nó không còn bước thay thế phi tuyến nào nên nó không làm bản mã khó phá hơn.";
            }

            return r.Round < totalRounds
                ? $"Khối {_selectedBlock.BlockIndex}, Vòng giải mã {r.Round}/{totalRounds}: đảo ngược từng phép biến đổi "
                    + $"InvShiftRows (dịch phải 0/1/2/3 cột) → InvSubBytes (tra S-box ngược) → AddRoundKey (XOR với {r.RoundKeyLabel}) → InvMixColumns (nhân đa thức nghịch đảo trên GF(2⁸))."
                : $"Khối {_selectedBlock.BlockIndex}, Vòng giải mã cuối {r.Round}/{totalRounds}: thực hiện InvShiftRows → InvSubBytes → AddRoundKey (XOR với {r.RoundKeyLabel}, không có InvMixColumns) và ra khối bản rõ 128 bit.";
        }
    }

    // ================================================================ Lệnh xử lý

    private void RebuildKeySchedule()
    {
        KeyError = string.Empty;
        _keyStatus = string.Empty;
        OnPropertyChanged(nameof(KeyStatus));

        ClearCipherState();
        RoundKeys.Clear();
        SelectedRoundKey = null;

        try
        {
            byte[] keyBytes = SymmetricKeyParser.Parse(
                _keyInput, _keyFormat, _keySizeBits / 8, $"AES-{_keySizeBits}");
            AesKeyScheduleResult schedule = AesKeySchedule.Expand(keyBytes);

            foreach (AesRoundKeyInfo roundKey in schedule.RoundKeys)
            {
                RoundKeys.Add(roundKey);
            }

            KeySchedule = schedule;
            SelectedRoundKey = RoundKeys.FirstOrDefault();
        }
        catch (ArgumentException ex)
        {
            KeySchedule = null;
            KeyError = Describe(ex);
        }
    }

    private void GenerateRandomKey()
    {
        string randomHex = SymmetricKeyParser.GenerateRandomHex(_keySizeBits / 8);
        _keyFormat = SymmetricKeyFormat.Hex;
        OnPropertyChanged(nameof(KeyFormat));
        OnPropertyChanged(nameof(KeyInputHint));

        _keyInput = randomHex;
        OnPropertyChanged(nameof(KeyInput));
        RebuildKeySchedule();

        KeyStatus = $"Đã sinh khoá AES-{_keySizeBits} ngẫu nhiên và tính {_keySchedule!.RoundKeys.Count} khoá vòng.";
    }

    private void SaveKeyFile() => TryAction(
        () =>
        {
            if (_keySchedule is null)
            {
                KeyError = $"Khoá AES-{_keySizeBits} hiện chưa hợp lệ nên chưa thể lưu ra file.";
                Notifier.Error(KeyError);
                return;
            }

            string? path = TextFileDialogs.WriteText(
                $"Lưu khoá bí mật AES-{_keySchedule.KeySizeBits}",
                KeyFileName,
                TextFileDialogs.TextFilter,
                SymmetricKeyFile.FormatAes(_keySchedule.RawKey));

            if (path is not null)
            {
                KeyStatus = $"Đã lưu khoá AES-{_keySchedule.KeySizeBits} vào {path}";
            }
        },
        error =>
        {
            KeyError = error;
            Notifier.Error(error);
        });

    private void LoadKeyFile() => TryAction(
        () =>
        {
            string? text = TextFileDialogs.ReadText(
                "Chọn file khoá AES", TextFileDialogs.TextFilter, TextFileDialogs.NumberMaxBytes);

            if (text is null)
            {
                return;
            }

            (int bits, byte[] keyBytes) = SymmetricKeyFile.ParseAes(text);

            _keySizeBits = bits;
            _keyFormat = SymmetricKeyFormat.Hex;
            _keyInput = Convert.ToHexString(keyBytes);
            OnPropertyChanged(nameof(KeySizeBits));
            OnPropertyChanged(nameof(KeyFormat));
            OnPropertyChanged(nameof(KeyInput));
            OnPropertyChanged(nameof(KeyInputHint));

            RebuildKeySchedule();
            KeyStatus = $"Đã tải khoá AES-{bits} từ file và tính {_keySchedule!.RoundKeys.Count} khoá vòng.";
        },
        error =>
        {
            KeyError = error;
            Notifier.Error(error);
        });

    private void Run(bool encrypting)
    {
        _status = string.Empty;
        OnPropertyChanged(nameof(Status));

        if (encrypting)
        {
            _encryptError = string.Empty;
            OnPropertyChanged(nameof(EncryptError));
        }
        else
        {
            _decryptError = string.Empty;
            OnPropertyChanged(nameof(DecryptError));
        }

        if (_keySchedule is null)
        {
            string message = $"Khoá AES-{_keySizeBits} hiện chưa hợp lệ. Hãy kiểm tra lại khoá ở tab 1 · Khoá & Mở rộng khoá.";
            if (encrypting)
            {
                EncryptError = message;
            }
            else
            {
                DecryptError = message;
            }

            return;
        }

        AesOperationResult? result = null;

        try
        {
            result = encrypting
                ? AesCipher.EncryptText(EncryptInput, _keySchedule.RawKey)
                : AesCipher.DecryptText(DecryptInput, _keySchedule.RawKey);

            _traceDirection = encrypting ? "mã hoá" : "giải mã";
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            _traceDirection = string.Empty;
            string message = Describe(ex);

            if (encrypting)
            {
                EncryptError = message;
            }
            else
            {
                DecryptError = message;
            }
        }

        if (encrypting)
        {
            _encryptResult = result;
        }
        else
        {
            _decryptResult = result;
        }

        BlockTraces.Clear();
        foreach (AesBlockTrace block in result?.Blocks ?? [])
        {
            BlockTraces.Add(block);
        }

        SelectedBlock = BlockTraces.FirstOrDefault();
        NotifyResultChanged();

        if (encrypting && result is not null)
        {
            DecryptInput = result.OutputText;
            Status = $"Đã mã hoá AES-{result.KeySizeBits} xong ({result.TotalBlockCount} khối 128 bit). "
                + "Bản mã Base64 đã chuyển sang ô Giải mã bên phải.";
        }
        else if (!encrypting && result is not null)
        {
            Status = $"Đã giải mã AES-{result.KeySizeBits} xong ({result.TotalBlockCount} khối 128 bit) và bỏ đệm PKCS#7.";
        }
    }

    private void LoadPlainTextFile() => TryAction(
        () =>
        {
            string? text = TextFileDialogs.ReadText(
                "Chọn file bản rõ", TextFileDialogs.TextFilter, TextFileDialogs.DocumentMaxBytes);

            if (text is not null)
            {
                EncryptInput = text;
                Status = "Đã tải bản rõ từ file.";
            }
        },
        error => EncryptError = error);

    private void SaveCipherFile() => TryAction(
        () =>
        {
            if (string.IsNullOrWhiteSpace(EncryptOutputBase64))
            {
                EncryptError = "Chưa có bản mã để lưu. Hãy bấm Mã hoá trước.";
                return;
            }

            string? path = TextFileDialogs.WriteText(
                "Lưu bản mã AES (Base64)", CipherFileName, TextFileDialogs.TextFilter, EncryptOutputBase64);

            if (path is not null)
            {
                Status = $"Đã lưu bản mã AES (Base64) vào {path}";
            }
        },
        error => EncryptError = error);

    private void LoadCipherFile() => TryAction(
        () =>
        {
            string? text = TextFileDialogs.ReadText(
                "Chọn file bản mã AES (Base64)", TextFileDialogs.TextFilter, TextFileDialogs.DocumentMaxBytes);

            if (text is not null)
            {
                DecryptInput = text.Trim();
                Status = "Đã tải bản mã AES từ file.";
            }
        },
        error => DecryptError = error);

    private void CopyOutput(bool encrypting) => TryAction(
        () =>
        {
            string content = encrypting ? EncryptOutputBase64 : DecryptOutput;
            if (string.IsNullOrEmpty(content))
            {
                return;
            }

            Clipboard.SetText(content);
            Status = encrypting
                ? "Đã sao chép bản mã AES (Base64) vào clipboard."
                : "Đã sao chép bản rõ vào clipboard.";
        },
        error =>
        {
            if (encrypting)
            {
                EncryptError = error;
            }
            else
            {
                DecryptError = error;
            }
        });

    private void RefreshSelectedRoundKeyMatrix()
    {
        SelectedRoundKeyCells.Clear();
        SelectedRoundKeyWords.Clear();

        if (_selectedRoundKey is not null)
        {
            foreach (string cell in _selectedRoundKey.ToRowMajorGridHex())
            {
                SelectedRoundKeyCells.Add(cell);
            }

            foreach (AesWordTrace word in _selectedRoundKey.Words)
            {
                SelectedRoundKeyWords.Add(word);
            }
        }

        OnPropertyChanged(nameof(SelectedRoundKeyTitle));
    }

    private void RefreshRoundTraces()
    {
        RoundTraces.Clear();

        if (_selectedBlock is not null)
        {
            foreach (AesRoundTrace round in _selectedBlock.Rounds)
            {
                RoundTraces.Add(round);
            }
        }

        // Mặc định chọn vòng 1 (nếu có) để người xem nhìn thấy ngay đủ 4 phép biến đổi State 4×4.
        SelectedRound = RoundTraces.Count > 1 ? RoundTraces[1] : RoundTraces.FirstOrDefault();
    }

    private void RefreshSelectedRoundStages()
    {
        SelectedRoundStages.Clear();

        if (_selectedRound is null)
        {
            return;
        }

        AesRoundTrace r = _selectedRound;

        SelectedRoundStages.Add(new AesMatrixStage(
            "Đầu vòng",
            r.Round == 0 ? "Khối 128 bit vào" : $"Từ cuối vòng {r.Round - 1}",
            AesCipher.ToRowMajorGridHex(r.StartState),
            IsKeyMatrix: false));

        if (r.Round == 0)
        {
            SelectedRoundStages.Add(new AesMatrixStage(
                $"Khoá {r.RoundKeyLabel}",
                "XOR vào State",
                AesCipher.ToRowMajorGridHex(r.RoundKey),
                IsKeyMatrix: true));

            SelectedRoundStages.Add(new AesMatrixStage(
                "Sau AddRoundKey",
                "Kết quả vòng 0",
                AesCipher.ToRowMajorGridHex(r.EndState),
                IsKeyMatrix: false));
            return;
        }

        if (!r.IsDecrypt)
        {
            if (r.Step1State is not null)
            {
                SelectedRoundStages.Add(new AesMatrixStage(
                    "1 · SubBytes",
                    "Thay byte bằng S-box",
                    AesCipher.ToRowMajorGridHex(r.Step1State),
                    IsKeyMatrix: false));
            }

            if (r.Step2State is not null)
            {
                SelectedRoundStages.Add(new AesMatrixStage(
                    "2 · ShiftRows",
                    "Dịch trái 0 / 1 / 2 / 3 cột",
                    AesCipher.ToRowMajorGridHex(r.Step2State),
                    IsKeyMatrix: false));
            }

            if (r.Step3State is not null)
            {
                SelectedRoundStages.Add(new AesMatrixStage(
                    "3 · MixColumns",
                    "Nhân cột trên GF(2⁸)",
                    AesCipher.ToRowMajorGridHex(r.Step3State),
                    IsKeyMatrix: false));
            }

            SelectedRoundStages.Add(new AesMatrixStage(
                $"Khoá {r.RoundKeyLabel}",
                "XOR vào State",
                AesCipher.ToRowMajorGridHex(r.RoundKey),
                IsKeyMatrix: true));

            SelectedRoundStages.Add(new AesMatrixStage(
                r.Step3State is not null ? "4 · AddRoundKey" : "3 · AddRoundKey",
                $"Cuối vòng {r.Round}",
                AesCipher.ToRowMajorGridHex(r.EndState),
                IsKeyMatrix: false));
            return;
        }

        // Chiều giải mã: InvShiftRows → InvSubBytes → ⊕ RoundKey → (InvMixColumns nếu chưa phải vòng cuối).
        if (r.Step1State is not null)
        {
            SelectedRoundStages.Add(new AesMatrixStage(
                "1 · InvShiftRows",
                "Dịch phải 0 / 1 / 2 / 3 cột",
                AesCipher.ToRowMajorGridHex(r.Step1State),
                IsKeyMatrix: false));
        }

        if (r.Step2State is not null)
        {
            SelectedRoundStages.Add(new AesMatrixStage(
                "2 · InvSubBytes",
                "Tra S-box nghịch đảo",
                AesCipher.ToRowMajorGridHex(r.Step2State),
                IsKeyMatrix: false));
        }

        SelectedRoundStages.Add(new AesMatrixStage(
            $"Khoá {r.RoundKeyLabel}",
            "XOR vào State",
            AesCipher.ToRowMajorGridHex(r.RoundKey),
            IsKeyMatrix: true));

        if (r.Step3State is not null)
        {
            SelectedRoundStages.Add(new AesMatrixStage(
                "3 · AddRoundKey",
                "Sau khi XOR khoá vòng",
                AesCipher.ToRowMajorGridHex(r.Step3State),
                IsKeyMatrix: false));

            SelectedRoundStages.Add(new AesMatrixStage(
                "4 · InvMixColumns",
                $"Cuối vòng {r.Round}",
                AesCipher.ToRowMajorGridHex(r.EndState),
                IsKeyMatrix: false));
        }
        else
        {
            SelectedRoundStages.Add(new AesMatrixStage(
                "3 · AddRoundKey",
                $"Kết quả vòng cuối {r.Round}",
                AesCipher.ToRowMajorGridHex(r.EndState),
                IsKeyMatrix: false));
        }
    }

    private void ClearCipherState()
    {
        _encryptResult = null;
        _decryptResult = null;
        _decryptInput = string.Empty;
        _traceDirection = string.Empty;
        _encryptError = string.Empty;
        _decryptError = string.Empty;

        BlockTraces.Clear();
        RoundTraces.Clear();
        SelectedRoundStages.Clear();
        SelectedBlock = null;

        OnPropertyChanged(nameof(DecryptInput));
        OnPropertyChanged(nameof(EncryptError));
        OnPropertyChanged(nameof(DecryptError));
        NotifyResultChanged();
    }

    private void NotifyResultChanged()
    {
        OnPropertyChanged(nameof(EncryptPaddedHex));
        OnPropertyChanged(nameof(EncryptOutputBase64));
        OnPropertyChanged(nameof(EncryptOutputView));
        OnPropertyChanged(nameof(EncryptWarning));
        OnPropertyChanged(nameof(DecryptPaddedHex));
        OnPropertyChanged(nameof(DecryptOutput));
        OnPropertyChanged(nameof(DecryptWarning));
        OnPropertyChanged(nameof(TraceTitle));
    }

    private static bool IsDefaultSampleHex(string value)
    {
        string trimmed = value.Trim();
        return string.Equals(trimmed, DefaultHex128, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, DefaultHex192, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, DefaultHex256, StringComparison.OrdinalIgnoreCase);
    }

    private static string DefaultHexFor(int keyBits) => keyBits switch
    {
        192 => DefaultHex192,
        256 => DefaultHex256,
        _ => DefaultHex128,
    };

    private static string Describe(Exception ex)
        => ex is ArgumentException { ParamName: { } paramName } argument
            ? argument.Message.Replace($" (Parameter '{paramName}')", string.Empty)
            : ex.Message;

    private static void TryAction(Action action, Action<string> showError)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or FormatException or InvalidOperationException or ArgumentException
            or NotSupportedException or ExternalException)
        {
            showError(Describe(ex));
        }
    }
}
