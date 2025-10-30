using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Secure.Abac.Policies;

namespace Secure.Abac.Crypto;

public static class PolicyCrypto
{
    
    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private static byte[] CanonicalBytes(PolicyBundle bundle)
    {
        var clone = new PolicyBundle
        {
            Version = bundle.Version,
            Tenant = bundle.Tenant,
            Combining = bundle.Combining,
            Policies = bundle.Policies,   
            Signature = null              
        };
        return JsonSerializer.SerializeToUtf8Bytes(clone, CanonicalJsonOptions);
    }
    
    public static string SignBundle(PolicyBundle bundle, RSA rsa)
    {
        var data = CanonicalBytes(bundle);
        var sig  = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return Convert.ToBase64String(sig);
    }

    public static bool VerifyBundle(PolicyBundle bundle, RSA rsa, string base64)
    {
        var data = CanonicalBytes(bundle);
        var sig  = Convert.FromBase64String(base64);
        return rsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }
    
    public static string Sign(PolicyBundle bundle, RSA rsa) => SignBundle(bundle, rsa);
    public static bool Verify(PolicyBundle bundle, RSA rsa, string base64) => VerifyBundle(bundle, rsa, base64);
    
    public static RSA LoadPrivateKeyPem(string pemPath)
    {
        var pem = File.ReadAllText(pemPath);
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return rsa;
    }

    public static RSA LoadPublicKeyPem(string pemPath)
    {
        var pem = File.ReadAllText(pemPath);
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return rsa;
    }

    public static (string privatePem, string publicPem) GenerateRsaKeyPair(int keySize = 2048)
    {
        using var rsa = RSA.Create(keySize);
        var priv = ExportPrivateKeyPem(rsa);
        var pub  = ExportPublicKeyPem(rsa);
        return (priv, pub);
    }

    public static string ExportPrivateKeyPem(RSA rsa)
    {
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN RSA PRIVATE KEY-----");
        sb.AppendLine(Convert.ToBase64String(rsa.ExportRSAPrivateKey(), Base64FormattingOptions.InsertLineBreaks));
        sb.AppendLine("-----END RSA PRIVATE KEY-----");
        return sb.ToString();
    }

    public static string ExportPublicKeyPem(RSA rsa)
    {
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN PUBLIC KEY-----");
        sb.AppendLine(Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo(), Base64FormattingOptions.InsertLineBreaks));
        sb.AppendLine("-----END PUBLIC KEY-----");
        return sb.ToString();
    }
}
