// Test fixture for workers/rules/governedcode-crypto.yml (C#). Not compiled.
using System;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

public class CryptoFixture
{
    public void Hashing(byte[] data)
    {
        // ruleid: governedcode.crypto.csharp.weak-hash
        var a = MD5.Create();
        // ruleid: governedcode.crypto.csharp.weak-hash
        var b = new SHA1Managed();
        // ok: governedcode.crypto.csharp.weak-hash
        var c = SHA256.Create();
    }

    public void Ciphers(byte[] key)
    {
        // ruleid: governedcode.crypto.csharp.weak-cipher
        var d = TripleDES.Create();
        // ok: governedcode.crypto.csharp.weak-cipher
        var aes = Aes.Create();
        // ruleid: governedcode.crypto.csharp.ecb-mode
        aes.Mode = CipherMode.ECB;
        // ok: governedcode.crypto.csharp.ecb-mode
        aes.Mode = CipherMode.CBC;
        // ruleid: governedcode.crypto.csharp.static-iv
        aes.IV = Encoding.UTF8.GetBytes("0000000000000000");
        // ruleid: governedcode.crypto.csharp.static-iv
        aes.IV = new byte[16];
        // ok: governedcode.crypto.csharp.static-iv
        aes.GenerateIV();
    }

    public void Keys()
    {
        // ruleid: governedcode.crypto.csharp.small-rsa-key
        var r1 = new RSACryptoServiceProvider(1024);
        // ruleid: governedcode.crypto.csharp.small-rsa-key
        var r2 = RSA.Create(512);
        // ok: governedcode.crypto.csharp.small-rsa-key
        var r3 = RSA.Create(3072);
    }

    public string Tokens()
    {
        // ruleid: governedcode.crypto.csharp.insecure-random-secret
        string resetToken = new Random().Next().ToString("x");
        // ok: governedcode.crypto.csharp.insecure-random-secret
        string csrfToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        // ok: governedcode.crypto.csharp.insecure-random-secret
        int delay = new Random().Next(100);
        return resetToken + csrfToken + delay;
    }

    public void Tls()
    {
        var handler = new HttpClientHandler();
        // ruleid: governedcode.crypto.csharp.tls-verification-disabled
        handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true;
        // ruleid: governedcode.crypto.csharp.tls-verification-disabled
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
        // ruleid: governedcode.crypto.csharp.tls-verification-disabled
        handler.SslProtocols = SslProtocols.Tls11;
        // ok: governedcode.crypto.csharp.tls-verification-disabled
        handler.SslProtocols = SslProtocols.Tls13;
    }

    public void Hardcoded()
    {
        var aes = Aes.Create();
        // ruleid: governedcode.crypto.csharp.hardcoded-key
        aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
        // ruleid: governedcode.crypto.csharp.hardcoded-key
        var signing = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("fixture-signing-key-not-real-0001"));
        // ok: governedcode.crypto.csharp.hardcoded-key
        aes.Key = Convert.FromBase64String(Environment.GetEnvironmentVariable("AES_KEY"));
    }
}
