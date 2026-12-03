using System.Collections.ObjectModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using RSA_Playfair_NT101.Core;
using RSA_Playfair_NT101.UI.Common;

namespace RSA_Playfair_NT101.UI.ViewModels;

/// <summary>Định dạng hiển thị bản mã cho các thuật toán mã khối đối xứng.</summary>
public enum SymmetricCipherDisplayFormat
{
    Base64,
    Hex,
}

/// <summary>Một ô trong lưới bit 8×8 của khoá DES 64-bit.</summary>
/// <param name="BitPosition">Vị trí bit đếm từ 1 đến 64 (từ trái sang phải).</param>
/// <param name="BitValue">Giá trị bit <c>'0'</c> hoặc <c>'1'</c>.</param>
/// <param name="IsParityBit">
/// Đúng với 8 bit cột cuối (vị trí 8, 16, 24, 32, 40, 48, 56, 64) bị hoán vị
/// PC-1 loại bỏ, rút khoá từ 64 bit xuống còn 56 bit hiệu dụng.
/// </param>
public sealed record DesKeyBitCell(int BitPosition, char BitValue, bool IsParityBit);

/// <summary>
/// ViewModel cho màn hình DES: khoá 64-bit → 16 khoá con 48-bit, mã hoá/giải mã
/// hai làn (ECB + PKCS#7) và vết chi tiết từng vòng Feistel cùng 8 hộp S-box.
/// </summary>
public sealed class DesViewModel : ViewModelBase
{
    private const string DefaultHexKey = "133457799BBCDFF1";
    private const string KeyFileName = "deskey.txt";
    private const string CipherFileName = "banma-des.txt";

    private SymmetricKeyFormat _keyFormat = SymmetricKeyFormat.Hex;
    private string _keyInput = DefaultHexKey;
    private DesKeyScheduleResult? _keySchedule;
    private string _keyError = string.Empty;
    private string _keyStatus = string.Empty;

    private string _encryptInput = "Xin chào!";
    private string _decryptInput = string.Empty;
    private SymmetricCipherDisplayFormat _cipherDisplayFormat = SymmetricCipherDisplayFormat.Base64;
    private DesOperationResult? _encryptResult;
    private DesOperationResult? _decryptResult;
    private DesBlockTrace? _selectedBlock;
    private DesRoundTrace? _selectedRound;
    private string _traceDirection = string.Empty;
    private string _encryptError = string.Empty;
    private string _decryptError = string.Empty;
    private string _status = string.Empty;

    public DesViewModel()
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

    /// <summary>64 ô bit của khoá DES xếp theo lưới 8×8; cột thứ 8 là 8 bit chẵn lẻ bị PC-1 bỏ đi.</summary>
    public ObservableCollection<DesKeyBitCell> KeyBitCells { get; } = [];

    /// <summary>16 khoá con 48-bit sinh từ khoá hiện tại.</summary>
    public ObservableCollection<DesSubkeyTrace> Subkeys { get; } = [];

    /// <summary>Danh sách vết từng khối 64-bit của lần chạy gần nhất.</summary>
    public ObservableCollection<DesBlockTrace> BlockTraces { get; } = [];

    /// <summary>16 vòng Feistel của khối đang chọn.</summary>
    public ObservableCollection<DesRoundTrace> RoundTraces { get; } = [];

    // ================================================================ Tab Khoá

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

    public string KeyInputHint => _keyFormat == SymmetricKeyFormat.Hex
        ? "Nhập đúng 16 ký tự thập lục phân (64 bit = 8 byte, cho phép chèn khoảng trắng). Ví dụ: 133457799BBCDFF1."
        : "Nhập đúng 8 byte UTF-8 (64 bit). Ví dụ chuỗi ASCII 8 ký tự: BAOMAT64. Lưu ý chữ tiếng Việt có dấu chiếm 2 hoặc 3 byte.";

    public DesKeyScheduleResult? KeySchedule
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

    public string KeyNotes
    {
        get
        {
            if (_keySchedule is null)
            {
                return "Khoá hiện chưa hợp lệ. Hãy nhập đủ 64 bit (8 byte) hoặc bấm \"Sinh khoá ngẫu nhiên\" để tính 16 khoá con.";
            }

            string text =
                "Khoá đầu vào dài 64 bit (8 byte), nhưng hoán vị PC-1 bỏ 8 bit kiểm tra chẵn lẻ "
                + "(cột thứ 8 trên lưới: vị trí 8, 16, 24, 32, 40, 48, 56, 64), nên khoá chỉ còn 56 bit "
                + "có tác dụng. 2⁵⁶ khoá là quá ít: máy tính ngày nay vét cạn hết được.";

            if (_keySchedule.IsWeakKey)
            {
                text += " Cảnh báo: khoá này thuộc nhóm khoá yếu của DES. Cả 16 khoá con đều giống nhau, "
                    + "nên mã hoá hai lần liên tiếp sẽ trả lại đúng bản rõ ban đầu.";
            }

            return text;
        }
    }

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
        ? "Vết từng khối 64 bit và 16 vòng Feistel"
        : $"Vết từng khối 64 bit (lần {_traceDirection} gần nhất)";

    public DesBlockTrace? SelectedBlock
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

    public DesRoundTrace? SelectedRound
    {
        get => _selectedRound;
        set
        {
            if (SetProperty(ref _selectedRound, value))
            {
                OnPropertyChanged(nameof(RoundExplanation));
            }
        }
    }

    /// <summary>Câu giải thích bằng lời các phép biến đổi trong vòng Feistel đang chọn.</summary>
    public string RoundExplanation
    {
        get
        {
            if (_selectedRound is null || _selectedBlock is null)
            {
                return string.Empty;
            }

            DesRoundTrace r = _selectedRound;
            string extra = r.Round == DesCipher.RoundCount
                ? $" Vì đây là vòng cuối (vòng 16), hai nửa được đảo chỗ thành Pre-output = R₁₆ ‖ L₁₆ = {_selectedBlock.PreOutputHex} rồi qua IP⁻¹ ra {_selectedBlock.OutputHex}."
                : string.Empty;

            return $"Khối {_selectedBlock.BlockIndex}, vòng {r.Round} (dùng khoá con {r.SubkeyLabel} = {r.SubkeyHex}): "
                + $"nửa phải R{r.Round - 1} = {r.RightInHex} được mở rộng E lên 48 bit, XOR với {r.SubkeyLabel}, "
                + $"nén qua 8 hộp S₁..S₈ ra {r.SBoxOutHex} rồi qua hoán vị P thành f = {r.FunctionOutHex}. "
                + $"Sau đó gán L{r.Round} = R{r.Round - 1} = {r.LeftOutHex} và R{r.Round} = L{r.Round - 1} ⊕ f = {r.RightOutHex}.{extra}";
        }
    }

    // ================================================================ Lệnh xử lý

    private void RebuildKeySchedule()
    {
        KeyError = string.Empty;
        _keyStatus = string.Empty;
        OnPropertyChanged(nameof(KeyStatus));

        ClearCipherState();
        KeyBitCells.Clear();
        Subkeys.Clear();

        try
        {
            byte[] keyBytes = SymmetricKeyParser.Parse(_keyInput, _keyFormat, DesCipher.KeyBytes, "DES");
            DesKeyScheduleResult schedule = DesKeySchedule.Generate(keyBytes);

            for (int bitIndex = 0; bitIndex < 64; bitIndex++)
            {
                int bitPos = bitIndex + 1;
                char bitChar = ((schedule.Key64 >> (63 - bitIndex)) & 1UL) == 1UL ? '1' : '0';
                KeyBitCells.Add(new DesKeyBitCell(bitPos, bitChar, IsParityBit: bitPos % 8 == 0));
            }

            foreach (DesSubkeyTrace subkey in schedule.Subkeys)
            {
                Subkeys.Add(subkey);
            }

            KeySchedule = schedule;
        }
        catch (ArgumentException ex)
        {
            KeySchedule = null;
            KeyError = Describe(ex);
        }
    }

    private void GenerateRandomKey()
    {
        string randomHex = SymmetricKeyParser.GenerateRandomHex(DesCipher.KeyBytes);
        _keyFormat = SymmetricKeyFormat.Hex;
        OnPropertyChanged(nameof(KeyFormat));
        OnPropertyChanged(nameof(KeyInputHint));

        _keyInput = randomHex;
        OnPropertyChanged(nameof(KeyInput));
        RebuildKeySchedule();

        KeyStatus = $"Đã sinh khoá DES ngẫu nhiên 64 bit: {randomHex}.";
    }

    private void SaveKeyFile() => TryAction(
        () =>
        {
            if (_keySchedule is null)
            {
                KeyError = "Khoá DES hiện chưa hợp lệ nên chưa thể lưu ra file.";
                Notifier.Error(KeyError);
                return;
            }

            string? path = TextFileDialogs.WriteText(
                "Lưu khoá bí mật DES",
                KeyFileName,
                TextFileDialogs.TextFilter,
                SymmetricKeyFile.FormatDes(_keySchedule.RawKey));

            if (path is not null)
            {
                KeyStatus = $"Đã lưu khoá DES vào {path}";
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
                "Chọn file khoá DES", TextFileDialogs.TextFilter, TextFileDialogs.NumberMaxBytes);

            if (text is null)
            {
                return;
            }

            byte[] keyBytes = SymmetricKeyFile.ParseDes(text);
            _keyFormat = SymmetricKeyFormat.Hex;
            OnPropertyChanged(nameof(KeyFormat));
            OnPropertyChanged(nameof(KeyInputHint));

            _keyInput = Convert.ToHexString(keyBytes);
            OnPropertyChanged(nameof(KeyInput));
            RebuildKeySchedule();

            KeyStatus = "Đã tải khoá DES từ file và tính lại 16 khoá con.";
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
            string message = "Khoá DES hiện chưa hợp lệ. Hãy kiểm tra lại khoá ở tab 1 · Khoá & Khoá con.";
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

        DesOperationResult? result = null;

        try
        {
            result = encrypting
                ? DesCipher.EncryptText(EncryptInput, _keySchedule.RawKey)
                : DesCipher.DecryptText(DecryptInput, _keySchedule.RawKey);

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
        foreach (DesBlockTrace block in result?.Blocks ?? [])
        {
            BlockTraces.Add(block);
        }

        SelectedBlock = BlockTraces.FirstOrDefault();
        NotifyResultChanged();

        if (encrypting && result is not null)
        {
            DecryptInput = result.OutputText;
            Status = $"Đã mã hoá DES xong ({result.TotalBlockCount} khối 64 bit). "
                + "Bản mã Base64 đã chuyển sang ô Giải mã bên phải.";
        }
        else if (!encrypting && result is not null)
        {
            Status = $"Đã giải mã DES xong ({result.TotalBlockCount} khối 64 bit) và bỏ đệm PKCS#7.";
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
                "Lưu bản mã DES (Base64)", CipherFileName, TextFileDialogs.TextFilter, EncryptOutputBase64);

            if (path is not null)
            {
                Status = $"Đã lưu bản mã DES (Base64) vào {path}";
            }
        },
        error => EncryptError = error);

    private void LoadCipherFile() => TryAction(
        () =>
        {
            string? text = TextFileDialogs.ReadText(
                "Chọn file bản mã DES (Base64)", TextFileDialogs.TextFilter, TextFileDialogs.DocumentMaxBytes);

            if (text is not null)
            {
                DecryptInput = text.Trim();
                Status = "Đã tải bản mã DES từ file.";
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
                ? "Đã sao chép bản mã DES (Base64) vào clipboard."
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

    private void RefreshRoundTraces()
    {
        RoundTraces.Clear();

        if (_selectedBlock is not null)
        {
            foreach (DesRoundTrace round in _selectedBlock.Rounds)
            {
                RoundTraces.Add(round);
            }
        }

        SelectedRound = RoundTraces.FirstOrDefault();
        OnPropertyChanged(nameof(RoundExplanation));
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
