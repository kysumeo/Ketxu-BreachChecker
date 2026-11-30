using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace KiemTraLoThongTin
{
    public class BreachRecord
    {
        public string TargetEmail { get; set; } = "";
        public string BreachName { get; set; } = "Không rõ";
        public string Domain { get; set; } = "Không rõ";
        public string BreachDate { get; set; } = "Không rõ";
        public long ExposedRecords { get; set; } = 0;
        public string ExposedRecordsFormatted => ExposedRecords > 0 ? ExposedRecords.ToString("N0") : "Không rõ";
        public string PasswordRisk { get; set; } = "Không rõ";
        public string Industry { get; set; } = "Không rõ";
        public string ExposedData { get; set; } = "Không rõ";
        public string Description { get; set; } = "Không có mô tả chi tiết từ nguồn API.";
        public string ApiSource { get; set; } = "";
    }

    public class PasswordCheckResult
    {
        public string PasswordValue { get; set; } = "";
        public int LeakCount { get; set; } = 0;
        public string LeakCountFormatted => LeakCount > 0 ? LeakCount.ToString("N0") : "0";
        public string StatusText => LeakCount > 0 ? "🚨 ĐÃ BỊ LỘ" : "✅ AN TOÀN";
        public string Recommendation => LeakCount > 0
            ? "NGỪNG DÙNG NGAY! Đổi mật khẩu mới dài >= 12 ký tự và bật 2FA."
            : "Chưa thấy trong kho lộ, vẫn nên dùng riêng cho từng tài khoản.";
    }

    public partial class MainWindow : Window
    {
        private static readonly HttpClient _httpClient = new HttpClient();
        private BreachRecord? _selectedBreach;
        private List<BreachRecord> _lastEmailResults = new List<BreachRecord>();
        private List<string> _lastScannedEmails = new List<string>();
        private List<PasswordCheckResult> _lastPasswordResults = new List<PasswordCheckResult>();
        private CancellationTokenSource? _emailCts;

        public MainWindow()
        {
            InitializeComponent();
            // Bắt buộc dùng TLS 1.2 trên .NET Framework 4.8 để gọi API HTTPS không bị lỗi SSL
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;

            _httpClient.Timeout = TimeSpan.FromSeconds(20);
            _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("KetxuTools-BreachChecker/2.1");
        }

        #region 1. QUÉT EMAIL (ĐƠN LẺ & HÀNG LOẠT + NẠP FILE + XUẤT LOG)

        private void BtnLoadEmailFile_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Chọn file chứa danh sách Email",
                Filter = "File văn bản / CSV (*.txt;*.csv)|*.txt;*.csv|Tất cả (*.*)|*.*"
            };

            if (dlg.ShowDialog() == true)
            {
                try
                {
                    string content = File.ReadAllText(dlg.FileName);
                    var emails = ExtractEmails(content);
                    if (emails.Count == 0)
                    {
                        MessageBox.Show("Không tìm thấy địa chỉ email hợp lệ nào trong file đã chọn.", "Thông báo", MessageBoxButton.OK, MessageBoxImage.Information);
                        return;
                    }
                    TxtEmails.Text = string.Join(Environment.NewLine, emails);
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Không thể đọc file: {ex.Message}", "Lỗi", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private void BtnStopEmailScan_Click(object sender, RoutedEventArgs e)
        {
            _emailCts?.Cancel();
            BtnStopEmailScan.IsEnabled = false;
        }

        private async void BtnCheckEmails_Click(object sender, RoutedEventArgs e)
        {
            var emails = ExtractEmails(TxtEmails.Text);
            if (emails.Count == 0)
            {
                MessageBox.Show("Vui lòng nhập ít nhất 1 địa chỉ Email hợp lệ (ví dụ: tenban@gmail.com).",
                                "Thiếu dữ liệu", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            _emailCts = new CancellationTokenSource();
            var token = _emailCts.Token;

            BtnCheckEmails.IsEnabled = false;
            BtnLoadEmailFile.IsEnabled = false;
            BtnStopEmailScan.IsEnabled = true;
            BtnExportEmailTxt.IsEnabled = false;
            BtnExportEmailCsv.IsEnabled = false;

            DgBreaches.ItemsSource = null;
            PanelDetail.Visibility = Visibility.Collapsed;
            _lastEmailResults.Clear();
            _lastScannedEmails = emails;

            PbEmailProgress.Minimum = 0;
            PbEmailProgress.Maximum = emails.Count;
            PbEmailProgress.Value = 0;
            LblEmailProgress.Text = $"0 / {emails.Count} email";

            SetEmailAlertState("loading",
                $"⏳ ĐANG QUÉT {emails.Count} EMAIL...",
                "Đang đối chiếu trực tiếp trên hệ thống XposedOrNot và LeakCheck...");

            int doneCount = 0;
            bool cancelled = false;

            try
            {
                foreach (var email in emails)
                {
                    token.ThrowIfCancellationRequested();

                    LblEmailAlertSub.Text = $"Đang kiểm tra: {email}...";
                    var emailBreaches = await ScanSingleEmailAsync(email, token);
                    _lastEmailResults.AddRange(emailBreaches);

                    doneCount++;
                    PbEmailProgress.Value = doneCount;
                    LblEmailProgress.Text = $"{doneCount} / {emails.Count} email";

                    if (doneCount < emails.Count)
                    {
                        await Task.Delay(180, token);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                cancelled = true;
            }
            catch (Exception ex)
            {
                SetEmailAlertState("warning", "⚠️ LỖI TRONG QUÁ TRÌNH QUÉT", ex.Message);
            }
            finally
            {
                _emailCts?.Dispose();
                _emailCts = null;
                BtnCheckEmails.IsEnabled = true;
                BtnLoadEmailFile.IsEnabled = true;
                BtnStopEmailScan.IsEnabled = false;
            }

            if (cancelled)
            {
                SetEmailAlertState("warning",
                    $"⏹ ĐÃ DỪNG QUÉT ({doneCount}/{emails.Count} EMAIL)",
                    $"Đã phát hiện {_lastEmailResults.Count} vụ rò rỉ trước khi dừng. Bạn vẫn có thể xem hoặc xuất log các kết quả đã quét.");
            }
            else if (_lastEmailResults.Count == 0)
            {
                SetEmailAlertState("safe",
                    $"✅ AN TOÀN: CHƯA PHÁT HIỆN RÒ RỈ ({doneCount} EMAIL ĐÃ QUÉT)",
                    "Không email nào trong danh sách xuất hiện trong các vụ rò rỉ công khai của XposedOrNot và LeakCheck.");
            }
            else
            {
                int affectedEmailsCount = _lastEmailResults.Select(x => x.TargetEmail).Distinct().Count();
                SetEmailAlertState("danger",
                    $"🚨 NGUY HIỂM! PHÁT HIỆN {_lastEmailResults.Count} VỤ RÒ RỈ TRÊN {affectedEmailsCount}/{doneCount} EMAIL!",
                    "Bấm vào từng dòng trong bảng bên dưới để xem thời điểm lộ, loại dữ liệu bị đánh cắp và hướng dẫn khắc phục ngay.");
            }

            if (_lastEmailResults.Count > 0)
            {
                DgBreaches.ItemsSource = _lastEmailResults;
                DgBreaches.SelectedIndex = 0;
                BtnExportEmailTxt.IsEnabled = true;
                BtnExportEmailCsv.IsEnabled = true;
            }
        }

        private async Task<List<BreachRecord>> ScanSingleEmailAsync(string email, CancellationToken token)
        {
            var taskXon = CheckXposedOrNotAnalyticsAsync(email, token);
            var taskLeakCheck = CheckLeakCheckAsync(email, token);

            await Task.WhenAll(taskXon, taskLeakCheck);

            var combined = new List<BreachRecord>();
            combined.AddRange(taskXon.Result);

            foreach (var lc in taskLeakCheck.Result)
            {
                var existing = combined.FirstOrDefault(x =>
                    x.BreachName.Equals(lc.BreachName, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(x.Domain) && x.Domain.Equals(lc.BreachName, StringComparison.OrdinalIgnoreCase)));

                if (existing != null)
                {
                    existing.ApiSource += " + LeakCheck";
                    if (existing.BreachDate == "Không rõ" && lc.BreachDate != "Không rõ")
                        existing.BreachDate = lc.BreachDate;
                }
                else
                {
                    combined.Add(lc);
                }
            }

            return combined.OrderByDescending(x => x.BreachDate).ToList();
        }

        private List<string> ExtractEmails(string rawText)
        {
            if (string.IsNullOrWhiteSpace(rawText)) return new List<string>();
            var tokens = rawText.Split(new[] { '\r', '\n', ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            return tokens
                .Select(t => t.Trim().ToLower())
                .Where(IsValidEmail)
                .Distinct()
                .ToList();
        }

        private void SetEmailAlertState(string state, string title, string subtitle)
        {
            LblEmailAlertTitle.Text = title;
            LblEmailAlertSub.Text = subtitle;

            switch (state)
            {
                case "danger":
                    BorderEmailAlert.Background = new SolidColorBrush(Color.FromRgb(69, 10, 10));
                    BorderEmailAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                    LblEmailAlertTitle.Foreground = new SolidColorBrush(Color.FromRgb(254, 202, 202));
                    LblEmailAlertSub.Foreground = new SolidColorBrush(Color.FromRgb(252, 165, 165));
                    break;
                case "safe":
                    BorderEmailAlert.Background = new SolidColorBrush(Color.FromRgb(6, 78, 59));
                    BorderEmailAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(16, 185, 129));
                    LblEmailAlertTitle.Foreground = new SolidColorBrush(Color.FromRgb(167, 243, 208));
                    LblEmailAlertSub.Foreground = new SolidColorBrush(Color.FromRgb(209, 250, 229));
                    break;
                case "warning":
                    BorderEmailAlert.Background = new SolidColorBrush(Color.FromRgb(69, 26, 3));
                    BorderEmailAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
                    LblEmailAlertTitle.Foreground = new SolidColorBrush(Color.FromRgb(253, 230, 138));
                    LblEmailAlertSub.Foreground = new SolidColorBrush(Color.FromRgb(254, 243, 199));
                    break;
                default:
                    BorderEmailAlert.Background = new SolidColorBrush(Color.FromRgb(15, 23, 42));
                    BorderEmailAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(51, 65, 85));
                    LblEmailAlertTitle.Foreground = new SolidColorBrush(Color.FromRgb(56, 189, 248));
                    LblEmailAlertSub.Foreground = new SolidColorBrush(Color.FromRgb(203, 213, 225));
                    break;
            }
        }

        private async Task<List<BreachRecord>> CheckXposedOrNotAnalyticsAsync(string email, CancellationToken token)
        {
            var list = new List<BreachRecord>();
            try
            {
                string url = $"https://api.xposedornot.com/v1/breach-analytics?email={Uri.EscapeDataString(email)}";
                var response = await _httpClient.GetAsync(url, token);

                if (response.StatusCode == HttpStatusCode.NotFound || !response.IsSuccessStatusCode)
                    return list;

                string json = await response.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(json);

                if (doc.RootElement.TryGetProperty("ExposedBreaches", out var exposed) &&
                    exposed.ValueKind == JsonValueKind.Object &&
                    exposed.TryGetProperty("breaches_details", out var details) &&
                    details.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in details.EnumerateArray())
                    {
                        list.Add(new BreachRecord
                        {
                            TargetEmail = email,
                            BreachName = GetJsonString(item, "breach", "Không rõ"),
                            Domain = GetJsonString(item, "domain", "Không rõ"),
                            BreachDate = GetJsonString(item, "xposed_date", "Không rõ"),
                            ExposedRecords = GetJsonLong(item, "xposed_records"),
                            PasswordRisk = TranslatePasswordRisk(GetJsonString(item, "password_risk", "unknown")),
                            Industry = GetJsonString(item, "industry", "Không rõ"),
                            ExposedData = GetJsonString(item, "xposed_data", "Không rõ").Replace(";", ", "),
                            Description = GetJsonString(item, "details", "Không có mô tả chi tiết."),
                            ApiSource = "XposedOrNot"
                        });
                    }
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { }
            return list;
        }

        private async Task<List<BreachRecord>> CheckLeakCheckAsync(string email, CancellationToken token)
        {
            var list = new List<BreachRecord>();
            try
            {
                string url = $"https://leakcheck.io/api/public?check={Uri.EscapeDataString(email)}";
                var response = await _httpClient.GetAsync(url, token);

                if (!response.IsSuccessStatusCode) return list;

                string json = await response.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(json);

                if (doc.RootElement.TryGetProperty("success", out var succ) && succ.GetBoolean() &&
                    doc.RootElement.TryGetProperty("found", out var found) && found.GetInt32() > 0 &&
                    doc.RootElement.TryGetProperty("sources", out var sources) && sources.ValueKind == JsonValueKind.Array)
                {
                    string fieldsStr = "Email, Mật khẩu (có thể)";
                    if (doc.RootElement.TryGetProperty("fields", out var fieldsElem) && fieldsElem.ValueKind == JsonValueKind.Array)
                    {
                        var fList = fieldsElem.EnumerateArray().Select(f => f.GetString()).Where(s => !string.IsNullOrEmpty(s));
                        if (fList.Any()) fieldsStr = string.Join(", ", fList);
                    }

                    foreach (var src in sources.EnumerateArray())
                    {
                        string name = GetJsonString(src, "name", "Không rõ");
                        string date = GetJsonString(src, "date", "Không rõ");
                        list.Add(new BreachRecord
                        {
                            TargetEmail = email,
                            BreachName = name,
                            Domain = name.Contains('.') ? name : "Không rõ",
                            BreachDate = string.IsNullOrWhiteSpace(date) ? "Không rõ" : date,
                            PasswordRisk = "Cần kiểm tra",
                            Industry = "Không rõ",
                            ExposedData = fieldsStr,
                            Description = $"Ghi nhận rò rỉ từ nguồn '{name}' thông qua hệ thống đối chiếu LeakCheck Public API.",
                            ApiSource = "LeakCheck"
                        });
                    }
                }
            }
            catch (OperationCanceledException) { throw; }
            catch { }
            return list;
        }

        private void DgBreaches_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            _selectedBreach = DgBreaches.SelectedItem as BreachRecord;
            if (_selectedBreach == null)
            {
                PanelDetail.Visibility = Visibility.Collapsed;
                return;
            }

            PanelDetail.Visibility = Visibility.Visible;
            TxtDetailEmail.Text = $"Email bị ảnh hưởng: {_selectedBreach.TargetEmail}";
            TxtDetailTitle.Text = _selectedBreach.BreachName;
            TxtDetailDomain.Text = $"Tên miền / Ứng dụng: {_selectedBreach.Domain}";
            TxtDetailDate.Text = _selectedBreach.BreachDate;
            TxtDetailRecords.Text = _selectedBreach.ExposedRecordsFormatted;
            TxtDetailPwdRisk.Text = _selectedBreach.PasswordRisk;
            TxtDetailIndustry.Text = _selectedBreach.Industry;
            TxtDetailExposedData.Text = _selectedBreach.ExposedData;
            TxtDetailDescription.Text = _selectedBreach.Description;
            TxtDetailGuide.Text = BuildRemediationGuide(_selectedBreach);
        }

        private void BtnCopyDetail_Click(object sender, RoutedEventArgs e)
        {
            if (_selectedBreach == null) return;
            string text = FormatBreachDetailText(_selectedBreach);
            Clipboard.SetText(text);
            MessageBox.Show("Đã copy đầy đủ thông tin vụ rò rỉ vào bộ nhớ tạm!", "Đã Copy", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void BtnSearchGoogle_Click(object sender, RoutedEventArgs e)
        {
            if (_selectedBreach == null) return;
            string query = Uri.EscapeDataString($"\"{_selectedBreach.BreachName}\" data breach");
            Process.Start(new ProcessStartInfo($"https://www.google.com/search?q={query}") { UseShellExecute = true });
        }

        private void BtnExportEmailTxt_Click(object sender, RoutedEventArgs e)
        {
            if (_lastEmailResults.Count == 0) return;

            var dlg = new SaveFileDialog
            {
                Title = "Lưu báo cáo rò rỉ Email (.TXT)",
                FileName = $"KetxuTools_BreachLog_{DateTime.Now:yyyyMMdd_HHmmss}.txt",
                Filter = "Text file (*.txt)|*.txt"
            };

            if (dlg.ShowDialog() == true)
            {
                var sb = new StringBuilder();
                sb.AppendLine("============================================================");
                sb.AppendLine("KETXU'S TOOLS - BÁO CÁO KIỂM TRA RÒ RỈ EMAIL");
                sb.AppendLine($"Thời điểm xuất: {DateTime.Now:dd/MM/yyyy HH:mm:ss}");
                sb.AppendLine($"Tổng email đã quét: {_lastScannedEmails.Count} | Tổng vụ rò rỉ phát hiện: {_lastEmailResults.Count}");
                sb.AppendLine("============================================================");
                sb.AppendLine();

                int idx = 1;
                foreach (var item in _lastEmailResults)
                {
                    sb.AppendLine($"--- #{idx++} ---");
                    sb.AppendLine(FormatBreachDetailText(item));
                    sb.AppendLine("Hướng dẫn xử lý:");
                    sb.AppendLine(BuildRemediationGuide(item));
                    sb.AppendLine();
                }

                File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
                MessageBox.Show("Đã xuất file log (.TXT) thành công!", "Hoàn tất", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }

        private void BtnExportEmailCsv_Click(object sender, RoutedEventArgs e)
        {
            if (_lastEmailResults.Count == 0) return;

            var dlg = new SaveFileDialog
            {
                Title = "Lưu bảng kết quả rò rỉ Email (.CSV)",
                FileName = $"KetxuTools_BreachLog_{DateTime.Now:yyyyMMdd_HHmmss}.csv",
                Filter = "CSV file (*.csv)|*.csv"
            };

            if (dlg.ShowDialog() == true)
            {
                var sb = new StringBuilder();
                sb.AppendLine("Email,NguonLo,TenMien,ThoiDiemLo,SoBanGhi,RuiRoMatKhau,LinhVuc,DuLieuBiLo,NguonCheck,MoTa");

                foreach (var r in _lastEmailResults)
                {
                    sb.AppendLine(string.Join(",",
                        CsvEscape(r.TargetEmail),
                        CsvEscape(r.BreachName),
                        CsvEscape(r.Domain),
                        CsvEscape(r.BreachDate),
                        CsvEscape(r.ExposedRecordsFormatted),
                        CsvEscape(r.PasswordRisk),
                        CsvEscape(r.Industry),
                        CsvEscape(r.ExposedData),
                        CsvEscape(r.ApiSource),
                        CsvEscape(r.Description)));
                }

                // UTF-8 BOM để Excel mở tiếng Việt không bị lỗi font
                File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
                MessageBox.Show("Đã xuất file bảng (.CSV) thành công!", "Hoàn tất", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }

        private string FormatBreachDetailText(BreachRecord r)
        {
            return $"• Email: {r.TargetEmail}\n" +
                   $"• Nguồn lộ: {r.BreachName} ({r.Domain})\n" +
                   $"• Thời điểm lộ: {r.BreachDate}\n" +
                   $"• Số bản ghi bị lộ: {r.ExposedRecordsFormatted}\n" +
                   $"• Rủi ro mật khẩu: {r.PasswordRisk}\n" +
                   $"• Lĩnh vực: {r.Industry}\n" +
                   $"• Dữ liệu bị lộ: {r.ExposedData}\n" +
                   $"• Mô tả: {r.Description}\n" +
                   $"• Nguồn kiểm tra: {r.ApiSource}";
        }

        private string CsvEscape(string input)
        {
            string val = (input ?? "").Replace("\"", "\"\"");
            return $"\"{val}\"";
        }

        private string BuildRemediationGuide(BreachRecord rec)
        {
            string name = (rec.BreachName + " " + rec.Domain).ToLower();
            var sb = new StringBuilder();

            if (name.Contains("facebook") || name.Contains("fb"))
            {
                sb.AppendLine("• Vào Cài đặt Facebook > Trung tâm tài khoản > Mật khẩu và bảo mật > Đổi mật khẩu ngay.");
                sb.AppendLine("• Vào mục 'Nơi bạn đã đăng nhập' và chọn Đăng xuất khỏi tất cả các thiết bị lạ.");
                sb.AppendLine("• Bật Xác thực 2 yếu tố (2FA) bằng ứng dụng Google Authenticator.");
            }
            else if (name.Contains("google") || name.Contains("gmail"))
            {
                sb.AppendLine("• Truy cập myaccount.google.com/security để đổi mật khẩu và bật Xác minh 2 bước.");
                sb.AppendLine("• Kiểm tra mục 'Thiết bị của bạn' và đăng xuất các máy lạ.");
            }
            else if (name.Contains("shopee") || name.Contains("lazada") || name.Contains("tiki"))
            {
                sb.AppendLine("• Đổi ngay mật khẩu đăng nhập và mã PIN ví thanh toán liên kết.");
                sb.AppendLine("• Cảnh giác cao độ với các cuộc gọi giả danh shipper hoặc nhân viên chăm sóc khách hàng đọc đúng thông tin cá nhân.");
            }
            else if (name.Contains("linkedin") || name.Contains("canva") || name.Contains("adobe") || name.Contains("dropbox"))
            {
                sb.AppendLine($"• Truy cập trang cài đặt bảo mật của {rec.BreachName} để đổi mật khẩu mới và bật 2FA.");
                sb.AppendLine("• Nếu bạn dùng chung mật khẩu này cho Email hoặc Ngân hàng, hãy đổi ngay trên các tài khoản đó.");
            }
            else
            {
                sb.AppendLine($"1. Đổi mật khẩu ngay tại '{rec.BreachName}' (nếu bạn vẫn còn sử dụng dịch vụ này).");
                sb.AppendLine("2. QUAN TRỌNG: Nếu bạn từng dùng chung mật khẩu đó cho Gmail, Facebook, Ngân hàng... hãy đổi mật khẩu ở TẤT CẢ các nơi đó ngay lập tức.");
                sb.AppendLine("3. Bật xác thực 2 bước (2FA) và chọn 'Đăng xuất khỏi tất cả thiết bị' trên các tài khoản quan trọng.");
                sb.AppendLine("4. Cảnh giác với email lừa đảo (phishing) hoặc tin nhắn tống tiền nhắc đến thông tin cũ của bạn.");
            }

            return sb.ToString().TrimEnd();
        }

        private string TranslatePasswordRisk(string risk)
        {
            return risk.ToLower() switch
            {
                "plaintext" => "RẤT CAO (Chữ thô)",
                "easytocrack" => "CAO (Dễ bẻ khóa)",
                "hardtocrack" => "TRUNG BÌNH",
                "unknown" => "Không rõ",
                _ => risk
            };
        }

        private string GetJsonString(JsonElement elem, string prop, string fallback)
        {
            if (elem.TryGetProperty(prop, out var val))
            {
                if (val.ValueKind == JsonValueKind.String) return val.GetString() ?? fallback;
                if (val.ValueKind == JsonValueKind.Number) return val.ToString();
            }
            return fallback;
        }

        private long GetJsonLong(JsonElement elem, string prop)
        {
            if (elem.TryGetProperty(prop, out var val))
            {
                if (val.ValueKind == JsonValueKind.Number && val.TryGetInt64(out long num)) return num;
                if (val.ValueKind == JsonValueKind.String && long.TryParse(val.GetString(), out long parsed)) return parsed;
            }
            return 0;
        }

        private bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email)) return false;
            return Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
        }

        #endregion

        #region 2. QUÉT MẬT KHẨU (ĐƠN LẺ & HÀNG LOẠT + XUẤT LOG)

        private async void BtnCheckPasswords_Click(object sender, RoutedEventArgs e)
        {
            var passwords = TxtPasswords.Text
                .Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries)
                .Select(p => p.Trim())
                .Where(p => !string.IsNullOrEmpty(p))
                .Distinct()
                .ToList();

            if (passwords.Count == 0)
            {
                MessageBox.Show("Vui lòng nhập ít nhất 1 mật khẩu cần kiểm tra.", "Thông báo", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            BtnCheckPasswords.IsEnabled = false;
            BtnExportPwdLog.IsEnabled = false;
            BtnCheckPasswords.Content = "ĐANG KIỂM TRA...";
            DgPasswords.ItemsSource = null;
            _lastPasswordResults.Clear();

            BorderPwdAlert.Background = new SolidColorBrush(Color.FromRgb(15, 23, 42));
            BorderPwdAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(51, 65, 85));
            LblPwdStatus.Foreground = new SolidColorBrush(Color.FromRgb(56, 189, 248));
            LblPwdStatus.Text = $"⏳ Đang kiểm tra {passwords.Count} mật khẩu qua HIBP k-Anonymity...";
            LblPwdAdvice.Text = "";

            try
            {
                foreach (var pwd in passwords)
                {
                    int leakCount = await QuerySinglePasswordLeakCountAsync(pwd);
                    _lastPasswordResults.Add(new PasswordCheckResult
                    {
                        PasswordValue = pwd,
                        LeakCount = leakCount
                    });
                }

                DgPasswords.ItemsSource = _lastPasswordResults;
                BtnExportPwdLog.IsEnabled = true;

                int leakedCount = _lastPasswordResults.Count(x => x.LeakCount > 0);
                if (leakedCount > 0)
                {
                    BorderPwdAlert.Background = new SolidColorBrush(Color.FromRgb(69, 10, 10));
                    BorderPwdAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                    LblPwdStatus.Foreground = new SolidColorBrush(Color.FromRgb(254, 202, 202));
                    LblPwdStatus.Text = $"🚨 CẢNH BÁO! PHÁT HIỆN {leakedCount}/{passwords.Count} MẬT KHẨU ĐÃ TỪNG BỊ LỘ!";
                    LblPwdAdvice.Foreground = new SolidColorBrush(Color.FromRgb(252, 165, 165));
                    LblPwdAdvice.Text = "Các mật khẩu có trạng thái [🚨 ĐÃ BỊ LỘ] ở bảng dưới cần được thay thế ngay lập tức và không dùng lại cho bất kỳ tài khoản nào.";
                }
                else
                {
                    BorderPwdAlert.Background = new SolidColorBrush(Color.FromRgb(6, 78, 59));
                    BorderPwdAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(16, 185, 129));
                    LblPwdStatus.Foreground = new SolidColorBrush(Color.FromRgb(167, 243, 208));
                    LblPwdStatus.Text = $"✅ AN TOÀN: CẢ {passwords.Count} MẬT KHẨU ĐỀU CHƯA THẤY TRONG KHO LỘ CỦA HIBP.";
                    LblPwdAdvice.Foreground = new SolidColorBrush(Color.FromRgb(209, 250, 229));
                    LblPwdAdvice.Text = "Dù chưa từng bị lộ, bạn vẫn nên dùng mật khẩu khác nhau cho từng tài khoản và bật xác thực 2 bước (2FA).";
                }
            }
            catch (Exception ex)
            {
                BorderPwdAlert.Background = new SolidColorBrush(Color.FromRgb(69, 26, 3));
                BorderPwdAlert.BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
                LblPwdStatus.Foreground = new SolidColorBrush(Color.FromRgb(253, 230, 138));
                LblPwdStatus.Text = "⚠️ Lỗi kết nối khi kiểm tra mật khẩu.";
                LblPwdAdvice.Text = ex.Message;
            }
            finally
            {
                BtnCheckPasswords.IsEnabled = true;
                BtnCheckPasswords.Content = "KIỂM TRA NGAY";
            }
        }

        private async Task<int> QuerySinglePasswordLeakCountAsync(string password)
        {
            string sha1Hash = ComputeSha1Hash(password);
            string prefix = sha1Hash.Substring(0, 5);
            string suffix = sha1Hash.Substring(5);

            string url = $"https://api.pwnedpasswords.com/range/{prefix}";
            string responseBody = await _httpClient.GetStringAsync(url);

            var lines = responseBody.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var line in lines)
            {
                var parts = line.Split(':');
                if (parts.Length == 2 && parts[0].Equals(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    if (int.TryParse(parts[1], out int count))
                        return count;
                }
            }
            return 0;
        }

        private void BtnExportPwdLog_Click(object sender, RoutedEventArgs e)
        {
            if (_lastPasswordResults.Count == 0) return;

            var dlg = new SaveFileDialog
            {
                Title = "Lưu báo cáo kiểm tra Mật khẩu (.TXT)",
                FileName = $"KetxuTools_PasswordLog_{DateTime.Now:yyyyMMdd_HHmmss}.txt",
                Filter = "Text file (*.txt)|*.txt"
            };

            if (dlg.ShowDialog() == true)
            {
                var sb = new StringBuilder();
                sb.AppendLine("============================================================");
                sb.AppendLine("KETXU'S TOOLS - BÁO CÁO KIỂM TRA MẬT KHẨU (HIBP k-Anonymity)");
                sb.AppendLine($"Thời điểm xuất: {DateTime.Now:dd/MM/yyyy HH:mm:ss}");
                sb.AppendLine("Lưu ý bảo mật: File này chứa danh sách mật khẩu bạn đã nhập để kiểm tra, hãy xóa sau khi xử lý xong.");
                sb.AppendLine("============================================================");
                sb.AppendLine();

                foreach (var p in _lastPasswordResults)
                {
                    sb.AppendLine($"• Mật khẩu: {p.PasswordValue} | Trạng thái: {p.StatusText} | Số lần lộ: {p.LeakCountFormatted}");
                    sb.AppendLine($"  Khuyến nghị: {p.Recommendation}");
                }

                File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
                MessageBox.Show("Đã xuất file log mật khẩu (.TXT) thành công!", "Hoàn tất", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }

        private string ComputeSha1Hash(string input)
        {
            using var sha1 = SHA1.Create();
            byte[] hashBytes = sha1.ComputeHash(Encoding.UTF8.GetBytes(input));
            var sb = new StringBuilder();
            foreach (byte b in hashBytes)
                sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        #endregion
    }
}