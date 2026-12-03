using System.Windows.Input;
using RSA_Playfair_NT101.UI.Common;

namespace RSA_Playfair_NT101.UI.ViewModels;

/// <summary>
/// Trang chủ: giới thiệu ngắn gọn và mở thẳng từng thuật toán.
/// </summary>
public sealed class HomeViewModel(
    Action openRsa,
    Action openPlayfair,
    Action openDes,
    Action openAes) : ViewModelBase
{
    public ICommand OpenRsaCommand { get; } = new RelayCommand(openRsa);

    public ICommand OpenPlayfairCommand { get; } = new RelayCommand(openPlayfair);

    public ICommand OpenDesCommand { get; } = new RelayCommand(openDes);

    public ICommand OpenAesCommand { get; } = new RelayCommand(openAes);
}
