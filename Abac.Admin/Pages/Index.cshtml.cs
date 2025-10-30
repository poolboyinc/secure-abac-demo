using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Secure.Abac.Policies;
using Secure.Abac.Storage;
using Secure.Abac.Crypto;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;

[Authorize]
[AutoValidateAntiforgeryToken]
public class IndexModel : PageModel
{
    private readonly FilePolicyStore _store;
    private readonly string _privKeyPath;
    private readonly string _pubKeyPath;

    public string? PolicyJson { get; set; }
    [TempData] public string? Flash { get; set; }
    
    public bool SignaturePresent { get; private set; }
    public bool? SignatureValid { get; private set; } = null;
    public string? SignatureMessage { get; private set; }

    public IndexModel(FilePolicyStore store)
    {
        _store = store;
        var policyDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AbacDemo");
        var keyDir = Path.Combine(policyDir, "keys");
        _privKeyPath = Path.Combine(keyDir, "policy.priv.pem");
        _pubKeyPath  = Path.Combine(keyDir, "policy.pub.pem");
    }

    public void OnGet()
    {
        LoadAndDescribeBundle();
    }

    public IActionResult OnPost(string policyJson)
    {
        try
        {
            var bundle = PolicyParser.FromJson(policyJson);

            var validator = new PolicyBundleValidator();
            var result = validator.Validate(bundle);
            if (!result.IsValid)
            {
                Flash = "Validation failed: " + string.Join("; ", result.Errors.Select(e => e.ErrorMessage));
                PolicyJson = policyJson;
                LoadSignatureInfo(bundle);
                return Page();
            }

            if (string.IsNullOrWhiteSpace(bundle.Tenant)) bundle.Tenant = "default";

            if (System.IO.File.Exists(_privKeyPath))
            {
                using var rsa = PolicyCrypto.LoadPrivateKeyPem(_privKeyPath);
                var sig = PolicyCrypto.SignBundle(bundle, rsa);
                bundle = new PolicyBundle
                {
                    Version = bundle.Version,
                    Tenant = bundle.Tenant,
                    Combining = bundle.Combining,
                    Policies = bundle.Policies,
                    Signature = new SignatureBlock { Alg = "RS256", ValueBase64 = sig }
                };
                Flash = "Policy signed & published successfully.";
            }
            else
            {
                Flash = "Policy published (unsigned). Generate keys on the Keys page.";
            }

            _store.Publish(bundle.Tenant, bundle);
            PolicyJson = JsonSerializer.Serialize(bundle, new JsonSerializerOptions { WriteIndented = true });

            LoadSignatureInfo(bundle);
        }
        catch (Exception ex)
        {
            Flash = "Error: " + ex.Message;
            PolicyJson = policyJson;
        }

        return Page();
    }

    private void LoadAndDescribeBundle()
    {
        var bundle = _store.Get();
        if (bundle is null)
        {
            PolicyJson = "";
            SignaturePresent = false;
            SignatureValid = null;
            SignatureMessage = "No bundle present on disk.";
            return;
        }

        PolicyJson = JsonSerializer.Serialize(bundle, new JsonSerializerOptions { WriteIndented = true });

        LoadSignatureInfo(bundle);
    }

    private void LoadSignatureInfo(PolicyBundle bundle)
    {
        SignaturePresent = bundle.Signature is not null && !string.IsNullOrWhiteSpace(bundle.Signature.ValueBase64);
        SignatureValid = null;
        SignatureMessage = null;

        if (!SignaturePresent)
        {
            SignatureMessage = "Bundle is not signed.";
            return;
        }

        if (!System.IO.File.Exists(_pubKeyPath))
        {
            SignatureMessage = "Bundle is signed but public key not available to verify.";
            return;
        }

        try
        {
            using var rsa = PolicyCrypto.LoadPublicKeyPem(_pubKeyPath);
            var ok = PolicyCrypto.VerifyBundle(bundle, rsa, bundle.Signature!.ValueBase64);
            SignatureValid = ok;
            SignatureMessage = ok ? "Signature valid." : "Signature verification FAILED (bundle may be tampered).";
        }
        catch (Exception ex)
        {
            SignatureValid = false;
            SignatureMessage = "Error verifying signature: " + ex.Message;
        }
    }
}
