using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace P7bVerify;

internal static class Program
{
    private const int ExitOk = 0; // 签名有效 + 证书链通过（未被篡改）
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
        if (args.Length < 1)
        {
            Console.WriteLine("P7bVerify.exe - WDAC 策略文件 PKCS#7 嵌入式签名 验签工具");
            Console.WriteLine("可用于验证 WDAC 策略文件中的 PKCS#7 嵌入式签名是否有效");
            Console.WriteLine("可判断 WDAC 策略 p7b 格式文件或 cip 格式文件是否被篡改，以及是否由 Microsoft Windows 签发（是否为 Windows 操作系统原生策略）");
            Console.WriteLine();
            Console.WriteLine("用法: P7bVerify.exe <policy.p7b(cip)> [detachedContent.bin]");
            Console.WriteLine("  policy.p7b          待验证的 WDAC 策略文件（包含嵌入式签名）");
            Console.WriteLine("  detachedContent.bin 可选，若签名是分离式的，传入被签名的原始内容");
            Console.WriteLine("示例: P7bVerify.exe SiPolicy.p7b");
            Console.WriteLine();
            Console.WriteLine("Author: wwwab");
            Console.WriteLine("Update: 2026-12-09");
            return ExitBadArgs;
        }

        try
        {
            int result = Run(args);
            Console.WriteLine();
            Console.WriteLine("================ 判定结论 ================");
            if (IsTampered(result) == true)
            {
                Console.Error.WriteLine("判定结论：【高风险】文件可能被篡改");
            } else if (IsTampered(result) == false)
            {
                Console.WriteLine("判定结论：【无风险】文件未被篡改");
            }
            else
            {
                Console.Error.WriteLine("判定结论：【未知】无法判定文件是否被篡改");
            }
            return result;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"未预期错误: {ex.Message}");
            Console.Error.WriteLine(ex.ToString());
            Console.Error.WriteLine($"  HResult = 0x{ex.HResult:X8}");
            return ExitUnexpected;
        }
    }

    private static int Run(string[] args)
    {
        string p7bPath = args[0];
        string? detachedPath = args.Length >= 2 ? args[1] : null;

        if (!File.Exists(p7bPath))
        {
            Console.Error.WriteLine($"文件不存在（或没有文件访问权限）: {p7bPath}");
            return ExitIoFailed;
        }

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

            // ---- 前置闸门：密码学验签不通过就不再执行完整验签 ----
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
}