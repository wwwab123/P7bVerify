using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace P7bVerify;

internal static class Program
{
    private const int ExitOk = 0; // 所有请求的验签通过，或仅密码学验签通过
    private const int ExitUnexpected = 1; // 未预期的异常
    private const int ExitBadArgs = 2; // 参数错误
    private const int ExitDecodeFailed = 3; // 不是有效 CMS（不可信）
    private const int ExitIoFailed = 4; // 文件读写失败
    private const int ExitCryptoFailed = 5; // 密码学验签失败（被篡改）
    private const int ExitChainFailed = 6; // 密码学验签通过，但完整证书链验签失败/证书有效期失败（未被篡改）

    // 根据退出码判断文件是否可能被篡改
    // true  => 密码学验签失败，文件被篡改；CMS 结构无效，内容不可信
    // false => 密码学验签通过，文件未被篡改
    private static bool? IsTampered(int exitCode) => exitCode switch
    {
        ExitOk or ExitChainFailed => false,
        ExitCryptoFailed or ExitDecodeFailed => true,
        _ => null,
    };

    private static int Main(string[] args)
    {
        var os = Environment.OSVersion;
        if (os.Platform != PlatformID.Win32NT)
        {
            Console.Error.WriteLine("此工具仅在 Windows 上运行。");
            return ExitUnexpected;
        }
        if (!ParseArguments(args, out List<string> policyInputs, out string? detachedPath, out bool checkChain, out string? logPath, out string error))
        {
            Console.WriteLine();
            Console.Error.WriteLine(error);
            Console.WriteLine();
            PrintUsage();
            return ExitBadArgs;
        }

        try
        {
            if (logPath == null)
            {
                return Run(policyInputs, detachedPath, checkChain);
            }
            else
            {
                return RunWithOptionalLog(policyInputs, detachedPath, checkChain, logPath);
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"未预期错误: {ex.Message}");
            Console.Error.WriteLine(ex.ToString());
            Console.Error.WriteLine($"  HResult = 0x{ex.HResult:X8}");
            return ExitUnexpected;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("P7bVerify.exe - WDAC 策略文件 PKCS#7 签名验签工具");
        Console.WriteLine("可用于验证 WDAC 策略文件中的 PKCS#7 嵌入式签名是否有效");
        Console.WriteLine("可判断 WDAC 策略 p7b 格式文件或 cip 格式文件是否被篡改，以及是否由 Microsoft Windows 签发（是否为 Windows 操作系统原生策略）");
        Console.WriteLine();
        Console.WriteLine("用法: P7bVerify.exe --policy <policy.p7b|目录> [--policy <policy.p7b|目录> ...] [--detached <detachedContent.bin>] [--check-chain] [-o|-w <file.log>]");
        Console.WriteLine("  -p, --policy       指定待验证的策略文件或目录；目录会递归查找 .p7b 和 .cip 文件");
        Console.WriteLine("  -d, --detached     可选，指定分离式签名所需的原始内容文件（应用于所有策略文件）");
        Console.WriteLine("  -c, --check-chain  可选，控制是否显示证书链通过数量及失败列表");
        Console.WriteLine("  -o, -w             可选，将扫描结果同时写入指定日志文件");
        Console.WriteLine("  -h, --help         显示此帮助");
        Console.WriteLine("示例: P7bVerify.exe -p SiPolicy.p7b -c -o file.log");
        Console.WriteLine();
        Console.WriteLine("Author: wwwab");
        Console.WriteLine("Update: 2026-12-09");
    }

    private static bool ParseArguments(string[] args, out List<string> policyInputs, out string? detachedPath, out bool checkChain, out string? logPath, out string error)
    {
        policyInputs = new List<string>();
        detachedPath = null;
        checkChain = false;
        logPath = null;
        error = string.Empty;
        bool detachedSpecified = false;
        bool logPathSpecified = false;

        switch (args.Length)
        {
            case 0:
                PrintUsage();
                Environment.Exit(ExitOk);
                return true;
            case 1:
                if (args[0] == "-h" || args[0] == "--help")
                {
                    PrintUsage();
                    Environment.Exit(ExitOk);
                    return true;
                }
                else
                {
                    error = $"未指定选项的路径: {args[0]}";
                    return false;
                }
        }

        for (int i = 0; i < args.Length; i++)
        {
            string option = args[i];
            if (option == "-h" || option == "--help")
            {
                PrintUsage();
                Environment.Exit(ExitOk);
                return true;
            }
            if (option == "-p" || option == "--policy")
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                {
                    error = $"参数 {option} 后必须指定文件或目录。";
                    return false;
                }
                policyInputs.Add(args[++i]);
            }
            else if (option == "-d" || option == "--detached")
            {
                if (detachedSpecified || i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                {
                    error = $"参数 {option} 必须且只能指定一次，且后面必须提供内容文件路径。";
                    return false;
                }
                detachedPath = args[++i];
                detachedSpecified = true;
            }
            else if (option == "-c" || option == "--check-chain")
            {
                if (checkChain)
                {
                    error = $"参数 {option} 只能指定一次。";
                    return false;
                }
                checkChain = true;
            }
            else if (option == "-o" || option == "-w" || option == "--output")
            {
                if (logPathSpecified || i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                {
                    error = $"参数 {option} 必须且只能指定一次，且后面必须提供日志文件写入路径。";
                    return false;
                }
                logPath = args[++i];
                logPathSpecified = true;
            }
            else
            {
                error = $"未知参数或未指定选项的路径: {option}";
                return false;
            }
        }

        if (policyInputs.Count == 0)
        {
            error = "至少需要一个 --policy 参数。";
            return false;
        }

        return true;
    }

    private static int Run(List<string> policyInputs, string? detachedPath, bool checkChain)
    {
        List<string> policyPaths = ExpandPolicyPaths(policyInputs, out bool expansionFailed);
        int cryptoPassedCount = 0;
        int chainPassedCount = 0;
        var cryptoFailedPaths = new List<string>();
        var chainFailedPaths = new List<string>();
        bool tampered = false;
        bool unexpected = false;
        bool ioFailed = expansionFailed || policyPaths.Count == 0;
        bool chainFailed = false;

        foreach (string policyPath in policyPaths)
        {
            Console.WriteLine();
            Console.WriteLine("========== 正在验证: {0} ==========", policyPath);
            int result = VerifyPolicy(policyPath, detachedPath);
            PrintPolicyVerdict(policyPath, result);
            if (result == ExitOk || result == ExitChainFailed)
                cryptoPassedCount++;
            else if (IsTampered(result) == true)
                cryptoFailedPaths.Add(policyPath);
            if (result == ExitOk)
                chainPassedCount++;
            if (result == ExitChainFailed)
                chainFailedPaths.Add(policyPath);
            tampered |= IsTampered(result) == true;
            unexpected |= result == ExitUnexpected;
            ioFailed |= result == ExitIoFailed;
            chainFailed |= result == ExitChainFailed;
        }

        int overallResult;
        if (tampered)
            overallResult = ExitCryptoFailed;
        else if (unexpected)
            overallResult = ExitUnexpected;
        else if (ioFailed)
            overallResult = ExitIoFailed;
        else
            overallResult = chainFailed ? ExitChainFailed : ExitOk;

        if (policyPaths.Count > 1)
            PrintOverallVerdict(overallResult);

        Console.WriteLine();
        Console.WriteLine("================ 扫描统计 ================");
        Console.WriteLine("扫描文件数量: {0}", policyPaths.Count);

        if (policyPaths.Count == 0)
        {
            Console.WriteLine("未找到任何有效的策略文件。");
            overallResult = ExitIoFailed;
            return overallResult;
        }

        Console.WriteLine(cryptoFailedPaths.Count == 0
            ? $"密码学验签通过数量: {cryptoPassedCount}（全部通过）"
            : $"密码学验签通过数量: {cryptoPassedCount} （【高风险】{cryptoFailedPaths.Count} 个未通过）");
        if (checkChain)
            Console.WriteLine(chainFailedPaths.Count == 0
                ? $"证书链验证通过数量: {chainPassedCount}（全部通过）"
                : $"证书链验证通过数量: {chainPassedCount} （【低风险】{chainFailedPaths.Count} 个未通过）");

        if (cryptoFailedPaths.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("【高风险】密码学验签未通过文件 [该文件可能已被篡改]：");
            foreach (string path in cryptoFailedPaths)
                Console.WriteLine(path);
        }

        if (chainFailedPaths.Count > 0 && checkChain)
        {
            Console.WriteLine();
            Console.WriteLine("【低风险】证书链验证未通过文件：");
            foreach (string path in chainFailedPaths)
                Console.WriteLine(path);
        }

        return overallResult;
    }

    private static void PrintPolicyVerdict(string policyPath, int exitCode)
    {
        Console.WriteLine();
        Console.WriteLine("================ 文件判定结论 ================");
        Console.WriteLine("文件: {0}", policyPath);

        if (IsTampered(exitCode) == true)
        {
            Console.Error.WriteLine("判定结论：【高风险】文件可能被篡改");
        }
        else if (IsTampered(exitCode) == false)
        {
            Console.WriteLine("判定结论：【无风险】文件未被篡改");
        }
        else
        {
            Console.Error.WriteLine("判定结论：【未知】无法判定文件是否被篡改");
        }
    }

    private static void PrintOverallVerdict(int exitCode)
    {
        Console.WriteLine();
        Console.WriteLine("================ 全部文件汇总判定结论 ================");
        if (IsTampered(exitCode) == true)
        {
            Console.Error.WriteLine("判定结论：【高风险】指定扫描的 WDAC 策略文件可能被篡改");
        }
        else if (IsTampered(exitCode) == false)
        {
            Console.WriteLine("判定结论：【无风险】指定扫描的 WDAC 策略文件未被篡改");
        }
        else
        {
            Console.Error.WriteLine("判定结论：【未知】无法判定指定扫描的 WDAC 策略文件是否被篡改");
        }
    }

    private static int RunWithOptionalLog(List<string> policyInputs, string? detachedPath, bool checkChain, string? logPath)
    {
        string fullLogPath = Path.GetFullPath(logPath);
        if (IsLogPathUnsafe(fullLogPath, policyInputs, detachedPath))
        {
            Console.Error.WriteLine("日志文件路径不能与策略文件或分离式内容文件相同，也不能覆盖扫描目录中的 .p7b/.cip 文件。");
            return ExitBadArgs;
        }

        TextWriter originalOut = Console.Out;
        TextWriter originalError = Console.Error;
        StreamWriter logWriter;
        try
        {
            logWriter = new StreamWriter(fullLogPath, append: true, encoding: new UTF8Encoding(false));
        }
        catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException)
        {
            Console.Error.WriteLine($"无法创建日志文件 {fullLogPath}: {ex.Message}");
            return ExitIoFailed;
        }

        try
        {
            Console.SetOut(new TeeTextWriter(originalOut, logWriter));
            Console.SetError(new TeeTextWriter(originalError, logWriter));
            Console.WriteLine("扫描结果写入日志: {0}", fullLogPath);
            Console.WriteLine("当前扫描时间（本地时间）: {0}", DateTime.Now);
            return Run(policyInputs, detachedPath, checkChain);
        }
        finally
        {
            try
            {
                Console.Out.Flush();
                Console.Error.Flush();
            }
            finally
            {
                Console.SetOut(originalOut);
                Console.SetError(originalError);
                logWriter.Dispose();
            }
        }
    }

    private static bool IsLogPathUnsafe(string logPath, List<string> policyInputs, string? detachedPath)
    {
        if (detachedPath != null && string.Equals(logPath, Path.GetFullPath(detachedPath), StringComparison.OrdinalIgnoreCase))
            return true;

        foreach (string input in policyInputs)
        {
            if (input != null && string.Equals(logPath, Path.GetFullPath(input), StringComparison.OrdinalIgnoreCase))
                return true;

            string directoryPrefix = Path.GetFullPath(input).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string extension = Path.GetExtension(logPath);
            bool policyExtension = string.Equals(extension, ".p7b", StringComparison.OrdinalIgnoreCase) || string.Equals(extension, ".cip", StringComparison.OrdinalIgnoreCase);
            if (policyExtension && logPath.StartsWith(directoryPrefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static List<string> ExpandPolicyPaths(List<string> policyInputs, out bool failed)
    {
        var paths = new List<string>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        failed = false;

        foreach (string input in policyInputs)
        {
            if (File.Exists(input))
            {
                AddPolicyPath(input, paths, seenPaths);
                continue;
            }

            if (!Directory.Exists(input))
            {
                Console.Error.WriteLine($"策略文件或目录不存在（或没有访问权限）: {input}");
                failed = true;
                continue;
            }

            try
            {
                string[] files = Directory.GetFiles(input, "*", SearchOption.AllDirectories);
                int matched = 0;
                foreach (string file in files)
                {
                    string extension = Path.GetExtension(file);
                    if (string.Equals(extension, ".p7b", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(extension, ".cip", StringComparison.OrdinalIgnoreCase))
                    {
                        AddPolicyPath(file, paths, seenPaths);
                        matched++;
                    }
                }

                if (matched == 0)
                {
                    Console.Error.WriteLine($"目录中未找到 .p7b 或 .cip 策略文件: {input}");
                    failed = true;
                }
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"无法搜索策略目录 {input}: {ex.Message}");
                failed = true;
            }
        }

        return paths;
    }

    private static void AddPolicyPath(string path, List<string> paths, HashSet<string> seenPaths)
    {
        string fullPath = Path.GetFullPath(path);
        if (seenPaths.Add(fullPath))
            paths.Add(fullPath);
    }

    private static int VerifyPolicy(string p7bPath, string? detachedPath)
    {
        try
        {
            byte[] p7bBytes = File.ReadAllBytes(p7bPath);

            // 1) 解码 PKCS#7
            SignedCms cms;
            byte[]? detachedData = null;

            if (detachedPath == null)
            {
                cms = new SignedCms();
                cms.Decode(p7bBytes);
            }
            else
            {
                if (!File.Exists(detachedPath))
                {
                    Console.Error.WriteLine($"分离式内容文件不存在: {detachedPath}");
                    return ExitIoFailed;
                }

                detachedData = File.ReadAllBytes(detachedPath);
                ContentInfo content = new ContentInfo(detachedData);
                cms = new SignedCms(content, detached: true);   // true = detached
                cms.Decode(p7bBytes);
            }

            Console.WriteLine("===== 文件信息 =====");
            Console.WriteLine("路径: {0}", p7bPath);
            Console.WriteLine("签名模式: {0}", detachedData == null ? "嵌入式 (embedded)" : "分离式 (detached)");
            if (detachedData != null)
                Console.WriteLine("内容文件: {0} ({1} 字节)", detachedPath, detachedData.Length);
            Console.WriteLine("签名者数量: {0}", cms.SignerInfos.Count);
            Console.WriteLine("内嵌证书数: {0}", cms.Certificates.Count);
            Console.WriteLine();

            // 2) 内嵌证书集合
            Console.WriteLine("================ 内嵌的证书集合 ================");
            foreach (X509Certificate2 cert in cms.Certificates)
                PrintCert(cert);

            // 3) 签名者信息
            Console.WriteLine("================ 签名者 SignerInfos ================");
            foreach (SignerInfo signer in cms.SignerInfos)
            {
                X509Certificate2? cert = signer.Certificate;

                Console.WriteLine("Signer: " + (cert?.Subject ?? "<证书不在集合中>"));
                Console.WriteLine("Issuer: " + (cert?.Issuer ?? "<未知>"));
                Console.WriteLine("Thumbprint: " + (cert?.Thumbprint ?? "<未知>"));
                Console.WriteLine("SignatureAlgorithm: " + signer.SignatureAlgorithm.FriendlyName
                                                  + $" ({signer.SignatureAlgorithm.Value})");

                if (cert != null)
                    PrintCert(cert);

                Console.WriteLine();
            }

            // 4) 仅密码学验签：判断文件是否被篡改，不处理证书链
            Console.WriteLine("================ CheckSignature(true) 密码学验签 ================");
            bool cryptoOk;
            try
            {
                if (detachedData == null) cms.CheckSignature(verifySignatureOnly: true);
                else cms.CheckSignature(true);

                cryptoOk = true;
                Console.WriteLine("OK：签名在密码学上有效（未检测到篡改）。");
            }
            catch (CryptographicException ex)
            {
                cryptoOk = false;
                Console.WriteLine($"FAILED: {ex.Message}");
                Console.WriteLine($"  HResult = 0x{ex.HResult:X8}");
            }

            // ---- 密码学验签不通过时，不再执行证书链验证 ----
            if (!cryptoOk)
            {
                Console.WriteLine();
                Console.WriteLine("================ 完整验签已被跳过 ================");
                Console.WriteLine("密码学验签未通过，文件可能被篡改；不再执行证书链验证。");
                return ExitCryptoFailed;
            }

            // 5) 完整验签：验证签名 + 验证证书链（含有效期）
            Console.WriteLine();
            Console.WriteLine("================ CheckSignature(false) 完整验签 ================");
            try
            {
                if (detachedData == null) cms.CheckSignature(verifySignatureOnly: false);
                else cms.CheckSignature(false);

                Console.WriteLine("OK：签名有效且证书链验证通过。");
                return ExitOk;                 // 未被篡改
            }
            catch (CryptographicException ex)
            {
                Console.WriteLine($"FAILED: {ex.Message}");
                Console.WriteLine($"  HResult = 0x{ex.HResult:X8}");
                Console.WriteLine("  提示：若错误为『根据当前系统时钟或签名文件中的时间戳验证时要求的证书不在有效期内』，");
                Console.WriteLine("        通常是因为 Microsoft Windows 叶子证书（2026-06-18 到期）或");
                Console.WriteLine("        Microsoft Windows Production PCA 2011（2026-10-20 到期）已过期。");
                Console.WriteLine("        这不代表文件被篡改，签名在密码学上仍然有效。");
                return ExitChainFailed;        // 未被篡改，仅证书链/有效期问题
            }
        }
        catch (CryptographicException ex)
        {
            Console.Error.WriteLine($"Decode 失败（不是有效的 PKCS#7/CMS 文件？）: {ex.Message}");
            Console.Error.WriteLine(ex.ToString());
            Console.Error.WriteLine($"  HResult = 0x{ex.HResult:X8}");
            return ExitDecodeFailed;
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"读取文件失败: {ex.Message}");
            Console.Error.WriteLine(ex.ToString());
            Console.Error.WriteLine($"  HResult = 0x{ex.HResult:X8}");
            return ExitIoFailed;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"未预期错误: {ex.Message}");
            Console.Error.WriteLine(ex.ToString());
            Console.Error.WriteLine($"  HResult = 0x{ex.HResult:X8}");
            return ExitUnexpected;
        }
    }

    private static void PrintCert(X509Certificate2 cert)
    {
        Console.WriteLine($"  Subject    : {cert.Subject}");
        Console.WriteLine($"  Issuer     : {cert.Issuer}");
        Console.WriteLine($"  NotBefore  : {cert.NotBefore:yyyy-MM-dd HH:mm:ss} (本地时间)");
        Console.WriteLine($"  NotAfter   : {cert.NotAfter:yyyy-MM-dd HH:mm:ss} (本地时间)");
        Console.WriteLine($"  Thumbprint : {cert.Thumbprint}");
        Console.WriteLine($"  NotAfter(UTC): {cert.NotAfter.ToUniversalTime():yyyy-MM-dd HH:mm:ss}");
        Console.WriteLine();
    }

    private sealed class TeeTextWriter : TextWriter
    {
        private readonly TextWriter _consoleWriter;
        private readonly TextWriter _logWriter;
        private readonly object _writeLock = new object();

        public TeeTextWriter(TextWriter consoleWriter, TextWriter logWriter)
        {
            _consoleWriter = consoleWriter;
            _logWriter = logWriter;
        }

        public override Encoding Encoding => _consoleWriter.Encoding;

        public override void Write(char value)
        {
            lock (_writeLock)
            {
                _consoleWriter.Write(value);
                _logWriter.Write(value);
            }
        }

        public override void Write(string value)
        {
            lock (_writeLock)
            {
                _consoleWriter.Write(value);
                _logWriter.Write(value);
            }
        }

        public override void Write(char[] buffer, int index, int count)
        {
            lock (_writeLock)
            {
                _consoleWriter.Write(buffer, index, count);
                _logWriter.Write(buffer, index, count);
            }
        }

        public override void Flush()
        {
            lock (_writeLock)
            {
                _consoleWriter.Flush();
                _logWriter.Flush();
            }
        }
    }
}