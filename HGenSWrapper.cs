using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Esiur.PPAP
{

    public class HGenSWrapper
    {


        [DllImport("S:\\Projects\\Esiur\\ppap\\x64\\Release\\HGenS.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern void GenCKKS(
            ulong[] seed,
            ulong poly_modulus_degree,
            ulong[] coeff_modulus_bits,
            ulong coeff_modulus_size,
            byte[] out_public_key, ref ulong out_public_key_size,
            byte[] out_secret_key, ref ulong out_secret_key_size,
            byte[] out_gk_key, ref ulong out_gk_key_size,
            byte[] out_rk_key, ref ulong out_rk_key_size);



        public static void HGenS()
        {
            ulong[] seed = new ulong[8] { 1, 2, 3, 4, 5, 6, 7, 8 }; // deterministic seed
            ulong polyModulusDegree = 8192;
            ulong[] coeffModulusBits = new ulong[] { 60, 40, 40, 60 };

            byte[] publicKeyBuffer = new byte[8192]; // adjust buffer size as needed
            byte[] secretKeyBuffer = new byte[4096];
            byte[] gKeyBuffer = new byte[4096];
            byte[] rKeyBuffer = new byte[4096];
            ulong pkSize = 0, skSize = 0, gkSize = 0, rkSize = 0;

            GenCKKS(
                seed, polyModulusDegree, coeffModulusBits, (ulong)coeffModulusBits.Length,
                publicKeyBuffer, ref pkSize,
                secretKeyBuffer, ref skSize,
                gKeyBuffer, ref gkSize,
                rKeyBuffer, ref rkSize);

            Console.WriteLine($"Public key size: {pkSize} bytes");
            Console.WriteLine($"Secret key size: {skSize} bytes");

            // Now publicKeyBuffer[0..pkSize-1] and secretKeyBuffer[0..skSize-1] contain your keys
        }

    }
}
