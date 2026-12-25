//! Canonical enumeration of all 288 solved 4x4 Sudoku grids (values `0..4`).

use std::sync::LazyLock;

/// A solved 4x4 Sudoku grid; cell `i` (row `i / 4`, column `i % 4`) holds `0..4`.
pub type Grid = [u8; 16];

/// All 288 solved 4x4 grids in canonical DFS order (cells `0..16`, values `0..4`).
pub static ALL: LazyLock<Box<[Grid; 288]>> = LazyLock::new(|| {
    fn fits(grid: &Grid, index: usize, value: u8) -> bool {
        let (row, col) = (index / 4, index % 4);
        for (prev, &cell) in grid.iter().enumerate().take(index) {
            let (pr, pc) = (prev / 4, prev % 4);
            if cell == value && (pr == row || pc == col || (pr / 2 == row / 2 && pc / 2 == col / 2))
            {
                return false;
            }
        }
        true
    }

    fn fill(grid: &mut Grid, index: usize, out: &mut Vec<Grid>) {
        if index == 16 {
            out.push(*grid);
            return;
        }
        for value in 0..4u8 {
            if fits(grid, index, value) {
                grid[index] = value;
                fill(grid, index + 1, out);
            }
        }
    }

    let mut out = Vec::with_capacity(288);
    let mut grid = [0u8; 16];
    fill(&mut grid, 0, &mut out);
    out.try_into().expect("exactly 288 4x4 solved grids")
});
