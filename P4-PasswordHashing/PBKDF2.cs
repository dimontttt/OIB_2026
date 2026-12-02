using System.Security.Cryptography;
using System.Text;

namespace P4_PasswordHashing
{
    public static class PBKDF2
    {
        public static byte[] GenerateSalt(int size = 32)
        {
            byte[] salt = new byte[size];
            RandomNumberGenerator.Fill(salt);
            return salt;
        }

        public static byte[] HashPassword(string password, byte[] salt, int iterations, HashAlgorithmName hashAlgorithm, int dkLen = 32)
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                salt,
                iterations,
                hashAlgorithm,
                dkLen
            );
        }
    }
}