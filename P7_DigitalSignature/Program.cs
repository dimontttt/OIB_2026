using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DigitalSignatureLab
{
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal class Program
    {
        private readonly static string CspContainerName = "RsaContainerLab7";

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            string publicKeyPath = "publicKey.xml";
            string originalMessage = "Важливе повідомлення для підпису ЕЦП";
            byte[] dataBytes = Encoding.UTF8.GetBytes(originalMessage);

            // 1. Генеруємо пару ключів у контейнер користувача та зберігаємо відкритий ключ у XML
            GenerateKeys(publicKeyPath);

            // 2. Підписуємо дані секретним ключем із контейнера
            byte[] signature = SignData(dataBytes);
            Console.WriteLine($"Повідомлення: {originalMessage}");
            Console.WriteLine($"ЕЦП (Base64): {Convert.ToBase64String(signature)}\n");

            // 3. Перевіряємо підпис оригінального повідомлення
            bool isValid = VerifySignature(publicKeyPath, dataBytes, signature);
            Console.WriteLine($"Перевірка оригінального тексту: {(isValid ? "ВІРНИЙ" : "НЕВІРНИЙ")}");

            // 4. Імітуємо підміну одного символу в повідомленні
            byte[] tamperedBytes = Encoding.UTF8.GetBytes("Важливе повідомлення для підпису ЕЦП!");
            bool isTamperedValid = VerifySignature(publicKeyPath, tamperedBytes, signature);
            Console.WriteLine($"Перевірка зміненого тексту: {(isTamperedValid ? "ВІРНИЙ" : "НЕВІРНИЙ")}");
        }

        public static void GenerateKeys(string publicKeyPath)
        {
            var cspParams = new CspParameters
            {
                KeyContainerName = CspContainerName
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParams))
            {
                rsa.PersistKeyInCsp = true;
                File.WriteAllText(publicKeyPath, rsa.ToXmlString(false));
            }
        }

        public static byte[] SignData(byte[] dataToSign)
        {
            var cspParams = new CspParameters
            {
                KeyContainerName = CspContainerName
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParams))
            {
                rsa.PersistKeyInCsp = true;

                var rsaFormatter = new RSAPKCS1SignatureFormatter(rsa);
                rsaFormatter.SetHashAlgorithm(nameof(SHA512));

                byte[] hashOfData;
                using (var sha512 = SHA512.Create())
                {
                    hashOfData = sha512.ComputeHash(dataToSign);
                }

                return rsaFormatter.CreateSignature(hashOfData);
            }
        }

        public static bool VerifySignature(string publicKeyPath, byte[] data, byte[] signature)
        {
            using (var rsa = new RSACryptoServiceProvider(2048))
            {
                rsa.PersistKeyInCsp = false;
                rsa.FromXmlString(File.ReadAllText(publicKeyPath));

                var rsaDeformatter = new RSAPKCS1SignatureDeformatter(rsa);
                rsaDeformatter.SetHashAlgorithm(nameof(SHA512));

                byte[] hashOfData;
                using (var sha512 = SHA512.Create())
                {
                    hashOfData = sha512.ComputeHash(data);
                }

                return rsaDeformatter.VerifySignature(hashOfData, signature);
            }
        }
    }
}