using System;

namespace SecureRnd
{
    internal class Program
    {
        static void Main()
        {
            Console.WriteLine("Generating secure random sequences (32 bytes):");

            for (int i = 1; i <= 3; i++)
            {
                byte[] bytes = SecureRandomGenerator.GenerateRndBytes(32);
                Console.WriteLine($"Attempt #{i}: {Convert.ToBase64String(bytes)}");
            }
        }
    }
}