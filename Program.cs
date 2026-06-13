using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace PasswordVault
{
    class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("=== Password Vault ===");
            Console.Write("Enter master password: ");
            string masterPassword = ReadPassword();

            var vault = new Vault(masterPassword);

            bool running = true;
            while (running)
            {
                Console.WriteLine("\n[1] Add password");
                Console.WriteLine("[2] Get password");
                Console.WriteLine("[3] List all entries");
                Console.WriteLine("[4] Delete entry");
                Console.WriteLine("[5] Exit");
                Console.Write("\nChoice: ");

                string choice = Console.ReadLine()?.Trim() ?? "";

                switch (choice)
                {
                    case "1":
                        AddEntry(vault);
                        break;
                    case "2":
                        GetEntry(vault);
                        break;
                    case "3":
                        ListEntries(vault);
                        break;
                    case "4":
                        DeleteEntry(vault);
                        break;
                    case "5":
                        running = false;
                        break;
                    default:
                        Console.WriteLine("Invalid choice.");
                        break;
                }
            }

            Console.WriteLine("Bye!");
        }

        static void AddEntry(Vault vault)
        {
            Console.Write("Service name (e.g. github): ");
            string service = Console.ReadLine()?.Trim() ?? "";
            Console.Write("Username: ");
            string username = Console.ReadLine()?.Trim() ?? "";
            Console.Write("Password: ");
            string password = ReadPassword();

            vault.AddEntry(service, username, password);
            Console.WriteLine($"Saved entry for '{service}'.");
        }

        static void GetEntry(Vault vault)
        {
            Console.Write("Service name: ");
            string service = Console.ReadLine()?.Trim() ?? "";
            var entry = vault.GetEntry(service);

            if (entry == null)
            {
                Console.WriteLine("Entry not found.");
                return;
            }

            Console.WriteLine($"Username: {entry.Username}");
            Console.WriteLine($"Password: {entry.Password}");
        }

        static void ListEntries(Vault vault)
        {
            var entries = vault.ListEntries();
            if (entries.Count == 0)
            {
                Console.WriteLine("No entries yet.");
                return;
            }

            Console.WriteLine("\nStored services:");
            foreach (var name in entries)
                Console.WriteLine($"  - {name}");
        }

        static void DeleteEntry(Vault vault)
        {
            Console.Write("Service name to delete: ");
            string service = Console.ReadLine()?.Trim() ?? "";
            bool deleted = vault.DeleteEntry(service);
            Console.WriteLine(deleted ? $"Deleted '{service}'." : "Entry not found.");
        }

        static string ReadPassword()
        {
            var sb = new StringBuilder();
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace && sb.Length > 0)
                {
                    sb.Remove(sb.Length - 1, 1);
                    Console.Write("\b \b");
                }
                else if (key.Key != ConsoleKey.Backspace)
                {
                    sb.Append(key.KeyChar);
                    Console.Write("*");
                }
            }
            Console.WriteLine();
            return sb.ToString();
        }
    }

    public class VaultEntry
    {
        public string Username { get; set; } = "";
        public string Password { get; set; } = "";
    }

    public class Vault
    {
        private readonly string _vaultPath = "vault.enc";
        private readonly byte[] _key;
        private Dictionary<string, VaultEntry> _entries;

        public Vault(string masterPassword)
        {
            _key = DeriveKey(masterPassword);
            _entries = LoadFromDisk();
        }

        private byte[] DeriveKey(string password)
        {
            byte[] salt = Encoding.UTF8.GetBytes("PasswordVaultSalt_v1");
            using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, 200_000, HashAlgorithmName.SHA256);
            return pbkdf2.GetBytes(32); // 256 bits
        }

        public void AddEntry(string service, string username, string password)
        {
            _entries[service.ToLower()] = new VaultEntry { Username = username, Password = password };
            SaveToDisk();
        }

        public VaultEntry? GetEntry(string service)
        {
            _entries.TryGetValue(service.ToLower(), out var entry);
            return entry;
        }

        public List<string> ListEntries() => new List<string>(_entries.Keys);

        public bool DeleteEntry(string service)
        {
            bool removed = _entries.Remove(service.ToLower());
            if (removed) SaveToDisk();
            return removed;
        }

        private void SaveToDisk()
        {
            string json = JsonSerializer.Serialize(_entries);
            byte[] plaintext = Encoding.UTF8.GetBytes(json);

            using var aes = Aes.Create();
            aes.Key = _key;
            aes.GenerateIV();

            using var ms = new MemoryStream();
            ms.Write(aes.IV, 0, aes.IV.Length); // prepend IV

            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                cs.Write(plaintext, 0, plaintext.Length);

            File.WriteAllBytes(_vaultPath, ms.ToArray());
        }

        private Dictionary<string, VaultEntry> LoadFromDisk()
        {
            if (!File.Exists(_vaultPath))
                return new Dictionary<string, VaultEntry>();

            byte[] data = File.ReadAllBytes(_vaultPath);

            using var aes = Aes.Create();
            aes.Key = _key;

            byte[] iv = new byte[16];
            Array.Copy(data, 0, iv, 0, 16);
            aes.IV = iv;

            using var ms = new MemoryStream(data, 16, data.Length - 16);
            using var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read);
            using var sr = new StreamReader(cs);

            try
            {
                string json = sr.ReadToEnd();
                return JsonSerializer.Deserialize<Dictionary<string, VaultEntry>>(json)
                       ?? new Dictionary<string, VaultEntry>();
            }
            catch
            {
                Console.WriteLine("Wrong master password or corrupted vault.");
                Environment.Exit(1);
                return new Dictionary<string, VaultEntry>();
            }
        }
    }
}
