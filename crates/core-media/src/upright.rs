use core_dsp::YuvI420Frame;

#[derive(Clone, Copy)]
pub(crate) struct Plane<'a> {
    pub data: &'a [u8],
    pub row_stride: usize,
    pub pixel_stride: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct SensorPicture<'a> {
    pub left: usize,
    pub top: usize,
    pub width: usize,
    pub height: usize,
    pub y: Plane<'a>,
    pub u: Plane<'a>,
    pub v: Plane<'a>,
}

struct TurnedPlane<'a> {
    data: &'a [u8],
    start: isize,
    step_x: isize,
    step_y: isize,
    width: usize,
    height: usize,
}

impl<'a> TurnedPlane<'a> {
    fn new(
        plane: Plane<'a>,
        (left, top): (usize, usize),
        (width, height): (usize, usize),
        clockwise: u16,
    ) -> Self {
        let row = plane.row_stride as isize;
        let pixel = plane.pixel_stride as isize;
        let corner = top as isize * row + left as isize * pixel;
        let last_x = width as isize - 1;
        let last_y = height as isize - 1;
        let (start, step_x, step_y) = match clockwise {
            90 => (corner + last_y * row, -row, pixel),
            180 => (corner + last_y * row + last_x * pixel, -pixel, -row),
            270 => (corner + last_x * pixel, row, -pixel),
            _ => (corner, pixel, row),
        };
        let (width, height) = if clockwise % 180 == 90 {
            (height, width)
        } else {
            (width, height)
        };
        Self {
            data: plane.data,
            start,
            step_x,
            step_y,
            width,
            height,
        }
    }

    fn at(&self, offset: isize) -> i32 {
        self.data
            .get(offset as usize)
            .copied()
            .map_or(128, i32::from)
    }

    fn crop_and_scale(&self, crop: Crop, out_w: usize, out_h: usize) -> Vec<u8> {
        let columns = sample_points(crop.left, crop.width, out_w, self.width, self.step_x);
        let rows = sample_points(crop.top, crop.height, out_h, self.height, self.step_y);
        let mut out = vec![0u8; out_w * out_h];
        for (line, &(row0, row1, down)) in out.chunks_exact_mut(out_w).zip(&rows) {
            let upper = self.start + row0;
            let lower = self.start + row1;
            for (slot, &(col0, col1, right)) in line.iter_mut().zip(&columns) {
                if right == 0 && down == 0 {
                    *slot = self.at(upper + col0) as u8;
                    continue;
                }
                let top = self.at(upper + col0) * (256 - right) + self.at(upper + col1) * right;
                let bottom = self.at(lower + col0) * (256 - right) + self.at(lower + col1) * right;
                *slot = ((top * (256 - down) + bottom * down + 32_768) >> 16) as u8;
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
struct Crop {
    left: f32,
    top: f32,
    width: f32,
    height: f32,
}

fn sample_points(
    from: f32,
    length: f32,
    count: usize,
    limit: usize,
    step: isize,
) -> Vec<(isize, isize, i32)> {
    let scale = length / count as f32;
    (0..count)
        .map(|i| {
            let position = (from + (i as f32 + 0.5) * scale - 0.5).clamp(0.0, limit as f32 - 1.0);
            let first = position.floor() as usize;
            let second = (first + 1).min(limit - 1);
            let weight = ((position - first as f32) * 256.0).round() as i32;
            (first as isize * step, second as isize * step, weight)
        })
        .collect()
}

pub(crate) fn upright_yuv_i420(
    picture: &SensorPicture,
    clockwise: u16,
    long_side: usize,
    short_side: usize,
) -> Option<YuvI420Frame> {
    if picture.width < 2 || picture.height < 2 || long_side < 2 || short_side < 2 {
        return None;
    }
    let turned = clockwise % 180 == 90;
    let (width, height) = if turned {
        (picture.height, picture.width)
    } else {
        (picture.width, picture.height)
    };
    let (out_w, out_h) = if width >= height {
        (long_side & !1, short_side & !1)
    } else {
        (short_side & !1, long_side & !1)
    };

    let wanted = out_w as f32 / out_h as f32;
    let (full_w, full_h) = (width as f32, height as f32);
    let (crop_w, crop_h) = if full_w / full_h > wanted {
        (full_h * wanted, full_h)
    } else {
        (full_w, full_w / wanted)
    };
    let crop = Crop {
        left: ((full_w - crop_w) / 2.0).floor(),
        top: ((full_h - crop_h) / 2.0).floor(),
        width: crop_w,
        height: crop_h,
    };
    let half = Crop {
        left: crop.left / 2.0,
        top: crop.top / 2.0,
        width: crop.width / 2.0,
        height: crop.height / 2.0,
    };

    let corner = (picture.left, picture.top);
    let half_corner = (picture.left / 2, picture.top / 2);
    let size = (picture.width, picture.height);
    let half_size = (picture.width / 2, picture.height / 2);
    let luma = TurnedPlane::new(picture.y, corner, size, clockwise);
    let blue = TurnedPlane::new(picture.u, half_corner, half_size, clockwise);
    let red = TurnedPlane::new(picture.v, half_corner, half_size, clockwise);
    let mut frame = YuvI420Frame {
        width: out_w,
        height: out_h,
        y: luma.crop_and_scale(crop, out_w, out_h),
        u: blue.crop_and_scale(half, out_w / 2, out_h / 2),
        v: red.crop_and_scale(half, out_w / 2, out_h / 2),
    };
    let video_luma: [u8; 256] = std::array::from_fn(video_range_luma);
    let video_colour: [u8; 256] = std::array::from_fn(video_range_colour);
    for value in &mut frame.y {
        *value = video_luma[usize::from(*value)];
    }
    for value in frame.u.iter_mut().chain(&mut frame.v) {
        *value = video_colour[usize::from(*value)];
    }
    Some(frame)
}

fn video_range_luma(full: usize) -> u8 {
    (16 + (full * 219 + 127) / 255) as u8
}

fn video_range_colour(full: usize) -> u8 {
    (16 + (full * 224 + 127) / 255) as u8
}

pub(crate) fn turn_for_upright(sensor_turn: u16, screen_turn: u16, faces_user: bool) -> u16 {
    if faces_user {
        (sensor_turn + screen_turn) % 360
    } else {
        (sensor_turn + 360 - screen_turn % 360) % 360
    }
}

pub(crate) fn choose_size(configurations: &[i32], format: i32) -> (i32, i32) {
    const OUTPUT: i32 = 0;
    configurations
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|entry| entry[0] == format && entry[3] == OUTPUT)
        .map(|entry| (entry[1], entry[2]))
        .filter(|&(width, height)| width >= 640 && height >= 480)
        .filter(|&(width, height)| width * 3 == height * 4 || width * 9 == height * 16)
        .min_by_key(|&(width, height)| width * height)
        .unwrap_or((640, 480))
}

pub(crate) fn choose_frame_rates(ranges: &[i32]) -> Option<[i32; 2]> {
    ranges
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .filter(|&[_, most]| most <= 30)
        .max_by_key(|&[least, most]| (most, least >= 15, -(least - 15).abs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_picture_is_turned_for_every_way_of_holding_the_phone() {
        assert_eq!(turn_for_upright(270, 0, true), 270);
        assert_eq!(turn_for_upright(270, 90, true), 0);
        assert_eq!(turn_for_upright(270, 270, true), 180);
        assert_eq!(turn_for_upright(90, 0, false), 90);
        assert_eq!(turn_for_upright(90, 90, false), 0);
        assert_eq!(turn_for_upright(90, 270, false), 180);
    }

    #[test]
    fn the_smallest_picture_that_is_large_enough_is_chosen() {
        let yuv = 0x23;
        let offered = [
            yuv, 4000, 3000, 0, yuv, 1280, 720, 0, yuv, 640, 480, 1, yuv, 800, 600, 0, 0x21, 640,
            480, 0, yuv, 720, 720, 0, yuv, 320, 240, 0,
        ];
        assert_eq!(choose_size(&offered, yuv), (800, 600));
        assert_eq!(choose_size(&[], yuv), (640, 480));
    }

    #[test]
    fn a_dark_room_does_not_slow_the_camera_to_a_crawl() {
        assert_eq!(
            choose_frame_rates(&[5, 30, 15, 15, 15, 30, 30, 30, 60, 60]),
            Some([15, 30])
        );
        assert_eq!(choose_frame_rates(&[7, 30, 30, 30]), Some([30, 30]));
        assert_eq!(choose_frame_rates(&[5, 20]), Some([5, 20]));
        assert_eq!(choose_frame_rates(&[60, 60]), None);
    }

    struct Sensor {
        y: Vec<u8>,
        uv: Vec<u8>,
        width: usize,
        height: usize,
        stride: usize,
    }

    impl Sensor {
        fn new(width: usize, height: usize, stride: usize) -> Self {
            let mut y = vec![0u8; stride * (height - 1) + width];
            let mut uv = vec![0u8; stride * (height / 2 - 1) + width - 1];
            for row in 0..height {
                for x in 0..width {
                    y[row * stride + x] = (16 + (x * 100 / width) + (row * 100 / height)) as u8;
                }
            }
            for row in 0..height / 2 {
                for x in 0..width / 2 {
                    uv[row * stride + x * 2] = (40 + x * 80 / (width / 2)) as u8;
                    if let Some(v) = uv.get_mut(row * stride + x * 2 + 1) {
                        *v = (140 + row * 80 / (height / 2)) as u8;
                    }
                }
            }
            Self {
                y,
                uv,
                width,
                height,
                stride,
            }
        }

        fn picture(&self) -> SensorPicture<'_> {
            SensorPicture {
                left: 0,
                top: 0,
                width: self.width,
                height: self.height,
                y: Plane {
                    data: &self.y,
                    row_stride: self.stride,
                    pixel_stride: 1,
                },
                u: Plane {
                    data: &self.uv,
                    row_stride: self.stride,
                    pixel_stride: 2,
                },
                v: Plane {
                    data: &self.uv[1..],
                    row_stride: self.stride,
                    pixel_stride: 2,
                },
            }
        }

        fn luma(&self, x: usize, y: usize) -> u8 {
            video_range_luma(usize::from(self.y[y * self.stride + x]))
        }
    }

    #[test]
    fn an_upright_picture_is_only_cropped() {
        let sensor = Sensor::new(640, 480, 704);
        let frame = upright_yuv_i420(&sensor.picture(), 0, 640, 360).unwrap();
        assert_eq!((frame.width, frame.height), (640, 360));
        for (x, y) in [(0, 0), (639, 0), (0, 359), (639, 359), (320, 180)] {
            assert_eq!(frame.y[y * 640 + x], sensor.luma(x, y + 60));
        }
    }

    #[test]
    fn a_phone_held_upright_gives_a_portrait_picture() {
        let sensor = Sensor::new(640, 480, 640);
        for (clockwise, (x, y)) in [(90, (0, 419)), (270, (639, 60))] {
            let frame = upright_yuv_i420(&sensor.picture(), clockwise, 640, 360).unwrap();
            assert_eq!((frame.width, frame.height), (360, 640));
            assert_eq!(frame.y.len(), 360 * 640);
            assert_eq!(frame.u.len(), 180 * 320);
            assert_eq!(frame.y[0], sensor.luma(x, y), "{clockwise} degrees");
        }
    }

    #[test]
    fn turning_four_ways_keeps_every_corner_in_its_place() {
        let sensor = Sensor::new(64, 64, 80);
        let corners = |frame: &YuvI420Frame| {
            let (w, h) = (frame.width, frame.height);
            [
                frame.y[0],
                frame.y[w - 1],
                frame.y[(h - 1) * w + w - 1],
                frame.y[(h - 1) * w],
            ]
        };
        let straight = corners(&upright_yuv_i420(&sensor.picture(), 0, 64, 64).unwrap());
        for quarter in 1..4u16 {
            let turned =
                corners(&upright_yuv_i420(&sensor.picture(), quarter * 90, 64, 64).unwrap());
            let mut expected = straight;
            expected.rotate_right(quarter as usize);
            assert_eq!(turned, expected, "{} degrees", quarter * 90);
        }
    }

    #[test]
    fn black_white_and_grey_keep_their_meaning_for_video() {
        assert_eq!([0, 255].map(video_range_luma), [16, 235]);
        assert_eq!([0, 128, 255].map(video_range_colour), [16, 128, 240]);
    }

    #[test]
    fn colours_turn_together_with_the_brightness() {
        let sensor = Sensor::new(640, 480, 640);
        let frame = upright_yuv_i420(&sensor.picture(), 90, 640, 360).unwrap();
        let (w, h) = (180, 320);
        let (top, bottom) = (frame.u[w / 2], frame.u[(h - 1) * w + w / 2]);
        let (left, right) = (frame.v[h / 2 * w], frame.v[h / 2 * w + w - 1]);
        assert!(top < 55 && bottom > 110, "blue {top} {bottom}");
        assert!(left > right + 35, "red {left} {right}");
    }

    #[test]
    fn smaller_sizes_and_odd_requests_stay_even() {
        let sensor = Sensor::new(1280, 720, 1280);
        for (long, short) in [(480, 272), (320, 176), (641, 361)] {
            let frame = upright_yuv_i420(&sensor.picture(), 270, long, short).unwrap();
            assert_eq!((frame.width, frame.height), (short & !1, long & !1));
            assert_eq!(frame.u.len(), frame.width / 2 * (frame.height / 2));
        }
        let nothing = SensorPicture {
            width: 0,
            ..sensor.picture()
        };
        assert!(upright_yuv_i420(&nothing, 0, 640, 360).is_none());
    }
}
