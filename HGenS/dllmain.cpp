// dllmain.cpp : Defines the entry point for the DLL application.

#include "seal/seal.h"
#include "seal/randomgen.h"
#include <iomanip> 

using namespace std;
using namespace seal;


#define EXPORT //extern "C" __declspec(dllexport)


//BOOL APIENTRY DllMain( HMODULE hModule,
//                       DWORD  ul_reason_for_call,
//                       LPVOID lpReserved
//                     )
//{
//    switch (ul_reason_for_call)
//    {
//    case DLL_PROCESS_ATTACH:
//    case DLL_THREAD_ATTACH:
//    case DLL_THREAD_DETACH:
//    case DLL_PROCESS_DETACH:
//        break;
//    }
//    return TRUE;
//}
//

EXPORT void GenCKKS(
	uint64_t seed[8],
	size_t poly_modulus_degree,
	size_t coeff_modulus_bits[],
	size_t coeff_modulus_size,
	uint8_t* out_public_key, size_t* out_public_key_size,
	uint8_t* out_secret_key, size_t* out_secret_key_size
/*	uint8_t* out_gk_key, size_t* out_gk_key_size,
	uint8_t* out_rk_key, size_t* out_rk_key_size*/)
{

	EncryptionParameters parms(scheme_type::ckks);
	parms.set_poly_modulus_degree(poly_modulus_degree);
	parms.set_coeff_modulus(CoeffModulus::Create(
		poly_modulus_degree,
		std::vector<int>(coeff_modulus_bits, coeff_modulus_bits + coeff_modulus_size)));


	auto seed2 = prng_seed_type{ seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7] };

	shared_ptr<UniformRandomGeneratorFactory> factory { new SEAL_DEFAULT_PRNG_FACTORY(seed2)};

	parms.set_random_generator(factory);

	auto context = SEALContext::SEALContext(parms);

	KeyGenerator keygen(context);
	Serializable<PublicKey> public_key = keygen.create_public_key();
	//Serializable<GaloisKeys> galois_key = keygen.create_galois_keys();
	//Serializable<RelinKeys> rk_key = keygen.create_relin_keys();

	SecretKey secret_key = keygen.secret_key();


	size_t sk_size = secret_key.save_size(compr_mode_type::zstd);
	size_t pk_size = public_key.save_size(compr_mode_type::zstd);
	//size_t gk_size = galois_key.save_size();
	//size_t rk_size = rk_key.save_size();

	*out_public_key_size = pk_size;
	*out_secret_key_size = sk_size;
	//*out_gk_key_size = gk_size;
	//*out_rk_key_size = rk_size;

	////vector<uint8_t> pk_bytes(pk_size);

	public_key.save(reinterpret_cast<seal_byte*>(out_public_key), pk_size, compr_mode_type::zstd);
	secret_key.save(reinterpret_cast<seal_byte*>(out_secret_key), sk_size, compr_mode_type::none);

	return;

	//std::stringstream pk_stream, sk_stream, gk_stream, rk_stream;

	//public_key.save(pk_stream);
	//secret_key.save(sk_stream);
	//galois_key.save(gk_stream);
	//rk_key.save(rk_stream);

	//std::string pk_str = pk_stream.str();
	//std::string sk_str = sk_stream.str();

	//std::string rk_str = rk_stream.str();
	//std::string gk_str = gk_stream.str();

	//*out_public_key_size = pk_str.size();
	//memcpy(out_public_key, pk_str.data(), pk_str.size());

	//*out_secret_key_size = sk_str.size();
	//memcpy(out_secret_key, sk_str.data(), sk_str.size());

	//*out_gk_key_size = gk_str.size();
	//memcpy(out_gk_key, gk_str.data(), gk_str.size());

	//*out_rk_key_size = rk_str.size();
	//memcpy(out_rk_key, rk_str.data(), rk_str.size());

}

int main()
{
	uint64_t seed[8] = { 0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444,
						 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888 };

	size_t poly_modulus_degree = 8192;
	size_t coeff_modulus_bits[] = { 60, 40, 40, 60 };
	size_t coeff_modulus_size = sizeof(coeff_modulus_bits) / sizeof(size_t);

	// Step 3: Allocate output buffers
	const size_t max_rk_size = 463360;
	const size_t max_gk_size = 463320;
	const size_t max_pk_size = 463620;
	const size_t max_sk_size = 463620;

	uint8_t * public_key = new uint8_t[max_pk_size];
	uint8_t * secret_key = new uint8_t[max_sk_size];
	uint8_t * gk_key = new uint8_t[max_gk_size];
	uint8_t * rk_key = new uint8_t[max_rk_size];

	size_t public_key_size = 0;
	size_t secret_key_size = 0;
	size_t r_key_size = 0;
	size_t g_key_size = 0;

	GenCKKS(
		seed, poly_modulus_degree, coeff_modulus_bits, coeff_modulus_size, public_key, &public_key_size, secret_key,
		&secret_key_size);

	// Step 5: Show results
	std::cout << "CKKS keys generated deterministically.\n";
	std::cout << "Public key size: " << public_key_size << " bytes\n";
	std::cout << "Secret key size: " << secret_key_size << " bytes\n";

	for (int i = 0; i < secret_key_size; i++) {
		cout << setw(2) << setfill('0') << hex << uppercase << (int)secret_key[i] << " ";
	}

	cout << "Microsoft SEAL version: " << SEAL_VERSION << endl;

	return 0;
}