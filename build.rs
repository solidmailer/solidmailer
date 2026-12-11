fn main() {
    // sqlx tracks existing migration files; tracking the directory also rebuilds
    // the embedded migrator when a new migration is added during development.
    println!("cargo::rerun-if-changed=migrations");
}
