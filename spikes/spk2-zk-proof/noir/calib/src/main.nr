global N: u32 = 8800;

fn main(x: Field, y: pub Field) {
    let mut acc = x;
    for i in 0..N {
        acc = std::hash::poseidon2_permutation([acc, i as Field, 1, 2])[0];
    }
    assert(acc != y);
}
