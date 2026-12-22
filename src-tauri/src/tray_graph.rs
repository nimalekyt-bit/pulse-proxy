use std::collections::VecDeque;

pub const TRAY_ICON_SIZE: u32 = 32;
pub const TRAY_HISTORY_LEN: usize = 28; // inner chart width (32 - 4px padding/border)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDisplayMode {
    Both,
    Incoming,
    Outgoing,
}

pub struct TrayTrafficState {
    pub show_traffic: bool,
    pub traffic_mode: TrafficDisplayMode,
    pub rx_history: VecDeque<u64>,
    pub tx_history: VecDeque<u64>,
}

impl TrayTrafficState {
    pub fn new() -> Self {
        let mut rx_history = VecDeque::with_capacity(TRAY_HISTORY_LEN);
        let mut tx_history = VecDeque::with_capacity(TRAY_HISTORY_LEN);
        for _ in 0..TRAY_HISTORY_LEN {
            rx_history.push_back(0);
            tx_history.push_back(0);
        }
        Self {
            show_traffic: true,
            traffic_mode: TrafficDisplayMode::Both,
            rx_history,
            tx_history,
        }
    }

    pub fn push_sample(&mut self, rx_bps: u64, tx_bps: u64) {
        self.rx_history.push_back(rx_bps);
        while self.rx_history.len() > TRAY_HISTORY_LEN {
            self.rx_history.pop_front();
        }
        self.tx_history.push_back(tx_bps);
        while self.tx_history.len() > TRAY_HISTORY_LEN {
            self.tx_history.pop_front();
        }
    }

    /// Renders a modern dark 32x32 RGBA live traffic sparkline icon for the Windows system tray.
    pub fn render_rgba(&self) -> Vec<u8> {
        let w = TRAY_ICON_SIZE as usize;
        let h = TRAY_ICON_SIZE as usize;
        let mut buf = vec![0u8; w * h * 4];

        let set_px = |b: &mut [u8], x: usize, y: usize, r: u8, g: u8, bl: u8, a: u8| {
            if x < w && y < h {
                let idx = (y * w + x) * 4;
                b[idx] = r;
                b[idx + 1] = g;
                b[idx + 2] = bl;
                b[idx + 3] = a;
            }
        };

        // 1. Dark rounded background (#0e1116) with crisp border (#2d3646)
        for y in 0..h {
            for x in 0..w {
                let is_corner = (x == 0 || x == w - 1) && (y == 0 || y == h - 1);
                if is_corner {
                    continue; // transparent rounded corner
                }
                let is_border = x == 0 || x == w - 1 || y == 0 || y == h - 1;
                if is_border {
                    set_px(&mut buf, x, y, 45, 54, 70, 255);
                } else {
                    // Subtle grid line at mid height
                    if y == h / 2 && x % 2 == 0 {
                        set_px(&mut buf, x, y, 26, 32, 42, 255);
                    } else {
                        set_px(&mut buf, x, y, 14, 17, 22, 245);
                    }
                }
            }
        }

        // 2. Determine dynamic vertical scale (minimum 64 KB/s so idle doesn't amplify noise)
        let mut max_val: u64 = 64 * 1024;
        for i in 0..TRAY_HISTORY_LEN {
            let rx = self.rx_history.get(i).copied().unwrap_or(0);
            let tx = self.tx_history.get(i).copied().unwrap_or(0);
            match self.traffic_mode {
                TrafficDisplayMode::Both => {
                    max_val = max_val.max(rx.max(tx));
                }
                TrafficDisplayMode::Incoming => {
                    max_val = max_val.max(rx);
                }
                TrafficDisplayMode::Outgoing => {
                    max_val = max_val.max(tx);
                }
            }
        }

        let chart_top = 3usize;
        let chart_bottom = h - 3; // exclusive
        let chart_h = chart_bottom - chart_top;

        // 3. Draw rolling area bars (RX = emerald #22c55e, TX = sky #38bdf8)
        for col in 0..TRAY_HISTORY_LEN {
            let x = col + 2;
            let rx = self.rx_history.get(col).copied().unwrap_or(0);
            let tx = self.tx_history.get(col).copied().unwrap_or(0);

            let rx_h = if matches!(self.traffic_mode, TrafficDisplayMode::Both | TrafficDisplayMode::Incoming) {
                ((rx as f64 / max_val as f64) * chart_h as f64).round() as usize
            } else {
                0
            };
            let tx_h = if matches!(self.traffic_mode, TrafficDisplayMode::Both | TrafficDisplayMode::Outgoing) {
                ((tx as f64 / max_val as f64) * chart_h as f64).round() as usize
            } else {
                0
            };

            let rx_h = rx_h.min(chart_h);
            let tx_h = tx_h.min(chart_h);

            // Draw RX area (emerald)
            if rx_h > 0 {
                let top_y = chart_bottom - rx_h;
                for y in top_y..chart_bottom {
                    if y == top_y {
                        set_px(&mut buf, x, y, 74, 222, 128, 255); // bright emerald crest
                    } else {
                        set_px(&mut buf, x, y, 22, 163, 74, 220); // emerald fill
                    }
                }
            }

            // Draw TX area overlaid (sky blue)
            if tx_h > 0 {
                let top_y = chart_bottom - tx_h;
                for y in top_y..chart_bottom {
                    if y == top_y {
                        set_px(&mut buf, x, y, 125, 211, 252, 255); // bright sky crest
                    } else if rx_h > 0 && y >= chart_bottom - rx_h {
                        // Blended cyan-blue where RX and TX overlap
                        set_px(&mut buf, x, y, 14, 165, 233, 215);
                    } else {
                        set_px(&mut buf, x, y, 56, 189, 248, 220);
                    }
                }
            }
        }

        // 4. Tiny baseline indicator (2px emerald/sky bar along bottom inner edge)
        for x in 2..(w - 2) {
            if matches!(self.traffic_mode, TrafficDisplayMode::Outgoing) {
                set_px(&mut buf, x, h - 2, 56, 189, 248, 200);
            } else {
                set_px(&mut buf, x, h - 2, 34, 197, 94, 180);
            }
        }

        buf
    }
}
