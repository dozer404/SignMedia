//! Measures how often fingerprints match when they should and when they should not.
//!
//!     cargo run --release --example fingerprint_evaluation
//!
//! All pictures are drawn here from fixed random numbers, so that anyone can repeat the
//! measurement. `docs/fingerprint-evaluation.md` explains the results.

use img_hash::image::imageops::FilterType;
use img_hash::image::{DynamicImage, ImageOutputFormat, Rgb, RgbImage};
use rand::{rngs::StdRng, Rng, SeedableRng};
use signmedia::fingerprint::{
    calculate_fingerprint_distance, compute_decoded_image_fingerprint, SIMILAR_DISTANCE,
};
use std::io::Cursor;

const PICTURES: usize = 400;
const SIZE: (u32, u32) = (480, 360);
const THRESHOLDS: [u32; 8] = [16, 32, 40, 48, 56, 64, 80, 96];

type Edit = fn(&DynamicImage) -> DynamicImage;

/// Soft light, a few overlapping shapes and some grain, like a simple photo.
fn scene(random: &mut StdRng) -> RgbImage {
    let (width, height) = SIZE;
    let color = |random: &mut StdRng| -> [f32; 3] { std::array::from_fn(|_| random.gen_range(0.0..255.0)) };
    let (top, bottom) = (color(random), color(random));
    let shapes: Vec<_> = (0..random.gen_range(4..14))
        .map(|_| {
            let center = (random.gen_range(0.0..1.0f32), random.gen_range(0.0..1.0f32));
            let radius = (random.gen_range(0.04..0.35f32), random.gen_range(0.04..0.35f32));
            (center, radius, random.gen_bool(0.5), color(random))
        })
        .collect();
    let mut picture = RgbImage::new(width, height);
    for (x, y, pixel) in picture.enumerate_pixels_mut() {
        let (u, v) = (x as f32 / width as f32, y as f32 / height as f32);
        let mut value: [f32; 3] = std::array::from_fn(|c| top[c] * (1.0 - v) + bottom[c] * v);
        for ((cx, cy), (rx, ry), is_round, color) in &shapes {
            let (dx, dy) = ((u - cx) / rx, (v - cy) / ry);
            let is_inside = if *is_round { dx * dx + dy * dy < 1.0 } else { dx.abs().max(dy.abs()) < 1.0 };
            if is_inside {
                value = std::array::from_fn(|c| color[c] * (0.8 + 0.2 * dx));
            }
        }
        let grain = random.gen_range(-6.0..6.0);
        *pixel = Rgb(value.map(|v| (v + grain).clamp(0.0, 255.0) as u8));
    }
    picture
}

/// Dark lines of "words" on white paper. All pages have the same layout.
fn page(random: &mut StdRng) -> RgbImage {
    let mut picture = RgbImage::from_pixel(SIZE.0, SIZE.1, Rgb([250, 250, 250]));
    for line in 0..22u32 {
        let mut x = 40;
        while x < SIZE.0 - 60 {
            let word = random.gen_range(8..40);
            for (dx, dy) in (0..word).flat_map(|dx| (0..7).map(move |dy| (dx, dy))) {
                if random.gen_bool(0.6) {
                    picture.put_pixel(x + dx, 20 + line * 15 + dy, Rgb([30, 30, 30]));
                }
            }
            x += word + 6;
        }
    }
    picture
}

/// The same studio picture each time, with another small object in it.
fn template(random: &mut StdRng) -> RgbImage {
    let mut picture = scene(&mut StdRng::seed_from_u64(99));
    let (x, y) = (random.gen_range(0..SIZE.0 - 50), random.gen_range(0..SIZE.1 - 50));
    let color = Rgb([random.gen(), random.gen(), random.gen()]);
    for (dx, dy) in (0..50).flat_map(|dx| (0..50).map(move |dy| (dx, dy))) {
        picture.put_pixel(x + dx, y + dy, color);
    }
    picture
}

fn jpeg(picture: &DynamicImage, quality: u8) -> DynamicImage {
    let mut bytes = Vec::new();
    picture.write_to(&mut Cursor::new(&mut bytes), ImageOutputFormat::Jpeg(quality)).unwrap();
    img_hash::image::load_from_memory(&bytes).unwrap()
}

/// Removes this share of the width and height, half on each side.
fn crop(picture: &DynamicImage, share: f32) -> DynamicImage {
    let (w, h) = (SIZE.0 as f32, SIZE.1 as f32);
    let cut = |length: f32, part: f32| (length * part) as u32;
    picture.crop_imm(cut(w, share / 2.0), cut(h, share / 2.0), cut(w, 1.0 - share), cut(h, 1.0 - share))
}

fn caption(picture: &DynamicImage) -> DynamicImage {
    let mut picture = picture.to_rgb8();
    for (x, y) in (0..SIZE.0).flat_map(|x| (SIZE.1 * 85 / 100..SIZE.1).map(move |y| (x, y))) {
        picture.put_pixel(x, y, Rgb([0, 0, 0]));
    }
    DynamicImage::ImageRgb8(picture)
}

const EDITS: [(&str, Edit); 14] = [
    ("JPEG, quality 75", |p| jpeg(p, 75)),
    ("JPEG, quality 20", |p| jpeg(p, 20)),
    ("Half size", |p| p.resize_exact(SIZE.0 / 2, SIZE.1 / 2, FilterType::Triangle)),
    ("Quarter size, then JPEG 50", |p| {
        jpeg(&p.resize_exact(SIZE.0 / 4, SIZE.1 / 4, FilterType::Triangle), 50)
    }),
    ("Squeezed to a square", |p| p.resize_exact(300, 300, FilterType::Triangle)),
    ("Black and white", |p| p.grayscale()),
    ("Brighter", |p| p.brighten(30)),
    ("More contrast", |p| p.adjust_contrast(25.0)),
    ("Black bar over the lowest 15%", caption),
    ("4% cut off", |p| crop(p, 0.04)),
    ("10% cut off", |p| crop(p, 0.10)),
    ("20% cut off", |p| crop(p, 0.20)),
    ("Mirrored", |p| p.fliph()),
    ("Turned by 90 degrees", |p| p.rotate90()),
];

fn distance(a: &str, b: &str) -> u32 {
    calculate_fingerprint_distance(a, b).unwrap()
}

fn print_row(name: &str, mut distances: Vec<u32>) {
    distances.sort_unstable();
    let count = distances.len();
    let shares = THRESHOLDS.map(|limit| {
        let below = distances.partition_point(|d| *d <= limit);
        format!("{:.2}%", 100.0 * below as f64 / count as f64)
    });
    let (low, middle, high) = (distances[0], distances[count / 2], distances[count - 1]);
    println!("| {name} | {count} | {low} / {middle} / {high} | {} |", shares.join(" | "));
}

fn main() {
    let draw = |seed: u64, count: usize, kind: fn(&mut StdRng) -> RgbImage| -> Vec<DynamicImage> {
        let mut random = StdRng::seed_from_u64(seed);
        (0..count).map(|_| DynamicImage::ImageRgb8(kind(&mut random))).collect()
    };
    let hash_all = |pictures: &[DynamicImage]| -> Vec<String> {
        pictures.iter().map(compute_decoded_image_fingerprint).collect()
    };
    let limits = THRESHOLDS.map(|limit| format!("≤ {limit}"));
    println!("Threshold in use: {SIMILAR_DISTANCE} of 256 bits\n");
    println!("| Compared | Pairs | Lowest / median / highest distance | {} |", limits.join(" | "));
    println!("| --- | --- | --- |{}", " --- |".repeat(limits.len()));

    let scenes = draw(1, PICTURES, scene);
    let hashes = hash_all(&scenes);
    for (name, edit) in EDITS {
        let edited: Vec<_> = scenes.iter().map(edit).collect();
        let distances = hashes.iter().zip(hash_all(&edited)).map(|(a, b)| distance(a, &b));
        print_row(name, distances.collect());
    }
    let sets = [
        ("Different scenes", hashes),
        ("Different pages of text", hash_all(&draw(2, 100, page))),
        ("Same scene, other small object", hash_all(&draw(3, 100, template))),
    ];
    for (name, set) in &sets {
        let pairs = (0..set.len()).flat_map(|a| (0..a).map(move |b| (a, b)));
        print_row(name, pairs.map(|(a, b)| distance(&set[a], &set[b])).collect());
    }
}
