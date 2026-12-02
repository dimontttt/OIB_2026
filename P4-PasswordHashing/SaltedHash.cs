using System;
using System.Security.Cryptography;

namespace P4_PasswordHashing
{
    public static class SaltedHash
    {
        public static byte[] GenerateSalt(int size = 32)
        {
            byte[] salt = new byte[size];
            RandomNumberGenerator.Fill(salt);
            return salt;
        }

        public static byte[] HashPasswordWithSalt(byte[] passwordBytes, byte[] saltBytes)
        {
            byte[] combinedBytes = new byte[passwordBytes.Length + saltBytes.Length];
            Array.Copy(passwordBytes, 0, combinedBytes, 0, passwordBytes.Length);
            Array.Copy(saltBytes, 0, combinedBytes, passwordBytes.Length, saltBytes.Length);

            using (var sha256 = SHA256.Create())
            {
                return sha256.ComputeHash(combinedBytes);
            }
        }
    }
}