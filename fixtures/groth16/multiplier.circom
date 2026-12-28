pragma circom 2.0.0;

// c = a * b, with a private. Public signals are [c, b]: outputs first.
template Multiplier() {
    signal input a;
    signal input b;
    signal output c;
    c <== a * b;
}

component main {public [b]} = Multiplier();
