pragma circom 2.0.0;

// Prove that you know a and b with c = a * b, for one recipient.
// Public signals are [c, recipient]: outputs first.
//
// The statement is a toy (a = 1 and b = c always works). A real circuit would
// prove something only the right person can know.
template Claim() {
    signal input a;
    signal input b;
    signal input recipient;
    signal output c;

    c <== a * b;

    // Uses recipient in a constraint, so a proof made for one recipient
    // doesn't verify for another.
    signal bound;
    bound <== recipient * recipient;
}

component main {public [recipient]} = Claim();
