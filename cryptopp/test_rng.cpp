// test_rng.cpp
#include <iostream>
#include <fstream>
#include <string>
#include "osrng.h"
#include "base64.h"
#include "secblock.h"
using namespace std;
using namespace CryptoPP;

int main(){
    try {
        AutoSeededRandomPool rng;
        SecByteBlock k(16);
        rng.GenerateBlock(k, k.size());
        string out;
        Base64Encoder enc(new StringSink(out), false);
        enc.Put(k, k.size());
        enc.MessageEnd();
        cout << "OK: RNG + Base64 produced: " << out << "\n";
        return 0;
    } catch(const std::exception &e){
        cerr << "EXCEPTION: " << e.what() << "\n";
        return 2;
    }
}
