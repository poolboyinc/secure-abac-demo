using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Secure.Abac.Crypto;

[Authorize]
[AutoValidateAntiforgeryToken]
public class KeysModel : PageModel
{
    private readonly string _privPath;
    private readonly string _pubPath;

    [TempData] public string? Flash { get; set; }
    public bool HasPrivate { get; private set; }
    public bool HasPublic  { get; private set; }

    public KeysModel()
    {
        var policyDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AbacDemo");
        var keyDir    = Path.Combine(policyDir, "keys");
        Directory.CreateDirectory(keyDir);
        _privPath = Path.Combine(keyDir, "policy.priv.pem");
        _pubPath  = Path.Combine(keyDir, "policy.pub.pem");
    }

    public void OnGet()
    {
        HasPrivate = System.IO.File.Exists(_privPath);
        HasPublic  = System.IO.File.Exists(_pubPath);
    }

    public IActionResult OnPostGenerate()
    {
        var (priv, pub) = PolicyCrypto.GenerateRsaKeyPair(2048);
        System.IO.File.WriteAllText(_privPath, priv);
        System.IO.File.WriteAllText(_pubPath,  pub);
        Flash = "Generated new RSA key pair.";
        return RedirectToPage("/Keys");
    }
}