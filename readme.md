# Windows DLL Injector Written in Rust

This project is based on Fluxsec's tutorial [here](https://fluxsec.red/remote-process-dll-injection)

It injects dll into remote process using LoadLibraryA through the Kernel32.dll

For the payload, I use some basic DLL I created [here](https://github.com/renoob21/rust_dll)
