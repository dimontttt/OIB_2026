using System;
using System.IO;
using System.Security.Cryptography;

namespace P6_RSA
{
    internal class RsaCipher
    {
        private readonly static string CspContainerName = "RsaContainer";

        private static RSAParameters _publicKey;
        private static RSAParameters _privateKey;

        // ==========================================
        // ЗАВДАННЯ 1: Ключі зберігаються у пам'яті
        // ==========================================
        public static void AssignNewKeyInMemory()
        {
            using (var rsa = new RSACryptoServiceProvider(2048))
            {
                rsa.PersistKeyInCsp = false;
                _publicKey = rsa.ExportParameters(false);
                _privateKey = rsa.ExportParameters(true);
            }
        }

        public static byte[] EncryptInMemory(byte[] dataToEncrypt)
        {
            byte[] cipherBytes;
            using (var rsa = new RSACryptoServiceProvider(2048))
            {
                rsa.PersistKeyInCsp = false;
                rsa.ImportParameters(_publicKey);
                cipherBytes = rsa.Encrypt(dataToEncrypt, true);
            }
            return cipherBytes;
        }

        public static byte[] DecryptInMemory(byte[] dataToDecrypt)
        {
            byte[] plainBytes;
            using (var rsa = new RSACryptoServiceProvider(2048))
            {
                rsa.PersistKeyInCsp = false;
                rsa.ImportParameters(_privateKey);
                plainBytes = rsa.Decrypt(dataToDecrypt, true);
            }
            return plainBytes;
        }

        // ==========================================
        // ЗАВДАННЯ 2: Ключі зберігаються у контейнері (CSP)
        // ==========================================
        public static void AssignNewKeyInCsp()
        {
            CspParameters cspParameters = new CspParameters(1)
            {
                KeyContainerName = CspContainerName,
                ProviderName = "Microsoft Strong Cryptographic Provider"
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParameters))
            {
                rsa.PersistKeyInCsp = true;
            }
        }

        public static byte[] EncryptWithCsp(byte[] dataToEncrypt)
        {
            byte[] cipherBytes;
            var cspParams = new CspParameters
            {
                KeyContainerName = CspContainerName
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParams))
            {
                rsa.PersistKeyInCsp = true;
                cipherBytes = rsa.Encrypt(dataToEncrypt, true);
            }
            return cipherBytes;
        }

        public static byte[] DecryptWithCsp(byte[] dataToDecrypt)
        {
            byte[] plainBytes;
            var cspParams = new CspParameters
            {
                KeyContainerName = CspContainerName
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParams))
            {
                rsa.PersistKeyInCsp = true;
                plainBytes = rsa.Decrypt(dataToDecrypt, true);
            }
            return plainBytes;
        }

        public static void DeleteKeyInCsp()
        {
            CspParameters cspParameters = new CspParameters
            {
                KeyContainerName = CspContainerName
            };

            using (var rsa = new RSACryptoServiceProvider(cspParameters))
            {
                rsa.PersistKeyInCsp = false;
                rsa.Clear();
            }
        }

        // ==========================================
        // ЗАВДАННЯ 3 і 4: Обмін ключами через XML-файли
        // ==========================================
        public static void GenerateOwnKeys(string publicKeyPath)
        {
            CspParameters cspParameters = new CspParameters(1)
            {
                KeyContainerName = CspContainerName,
                ProviderName = "Microsoft Strong Cryptographic Provider"
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParameters))
            {
                rsa.PersistKeyInCsp = true;
                File.WriteAllText(publicKeyPath, rsa.ToXmlString(false));
            }
        }

        public static void EncryptDataToFile(string publicKeyPath, byte[] dataToEncrypt, string cipherTextPath)
        {
            byte[] cipherBytes;
            using (var rsa = new RSACryptoServiceProvider(2048))
            {
                rsa.PersistKeyInCsp = false;
                rsa.FromXmlString(File.ReadAllText(publicKeyPath));
                cipherBytes = rsa.Encrypt(dataToEncrypt, true);
            }
            File.WriteAllBytes(cipherTextPath, cipherBytes);
        }

        public static byte[] DecryptDataFromFile(string cipherTextPath)
        {
            byte[] cipherBytes = File.ReadAllBytes(cipherTextPath);
            byte[] plainTextBytes;

            var cspParams = new CspParameters
            {
                KeyContainerName = CspContainerName
            };

            using (var rsa = new RSACryptoServiceProvider(2048, cspParams))
            {
                rsa.PersistKeyInCsp = true;
                plainTextBytes = rsa.Decrypt(cipherBytes, true);
            }
            return plainTextBytes;
        }
    }
}