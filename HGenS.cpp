// HGenS.cpp
#include "seal/seal.h"

extern "C"
{
    __declspec(dllexport) void GenerateCKKSKeysDeterministic(
        uint64_t seed[8],
        size_t poly_modulus_degree,
        size_t coeff_modulus_bits[],
        size_t coeff_modulus_size,
        uint8_t* out_public_key, size_t* out_public_key_size,
        uint8_t* out_secret_key, size_t* out_secret_key_size)
    {
        using namespace seal;

        EncryptionParameters parms(scheme_type::ckks);
        parms.set_poly_modulus_degree(poly_modulus_degree);
        parms.set_coeff_modulus(CoeffModulus::Create(
            poly_modulus_degree,
            std::vector<int>(coeff_modulus_bits, coeff_modulus_bits + coeff_modulus_size)));

        auto rng_factory = std::make_shared<BlakePRNGFactory>(
            random_seed_type{ seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7] });

        parms.set_random_generator(rng_factory);

        auto context = SEALContext::Create(parms);

        KeyGenerator keygen(context);
        PublicKey public_key = keygen.public_key();
        SecretKey secret_key = keygen.secret_key();

        std::stringstream pk_stream, sk_stream;
        public_key.save(pk_stream);
        secret_key.save(sk_stream);

        std::string pk_str = pk_stream.str();
        std::string sk_str = sk_stream.str();

        *out_public_key_size = pk_str.size();
        memcpy(out_public_key, pk_str.data(), pk_str.size());

        *out_secret_key_size = sk_str.size();
        memcpy(out_secret_key, sk_str.data(), sk_str.size());
    }
}
//cl /LD HGenS.cpp /I"S:\vcpkg\installed\arm64-windows\include\SEAL-4.1" /I"S:\vcpkg\installed\arm64-windows\include\gsl" "S:\vcpkg\installed\arm64-windows\lib\seal-4.1.lib" /link /OUT:HGenS.dll

/*
using System;
using System.Runtime.InteropServices;



*/