//! ZEC price data stored in the wallet file.

use std::{
    collections::HashSet,
    io::{Read, Write},
};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use zcash_encoding::{Optional, Vector};

use crate::serialization::ReadableWriteable;

/// Price of ZEC in USD at a given point in time.
#[derive(Debug, Clone, Copy)]
pub struct Price {
    /// Time in seconds.
    pub time: u32,
    /// ZEC price in USD.
    pub price_usd: f32,
}

/// Price list for wallets to maintain an updated list of daily ZEC prices.
#[derive(Debug)]
pub struct PriceList {
    current_price: Option<Price>,
    /// Historical price data by day.
    daily_prices: Vec<Price>,
    /// Time of last historical price update in seconds.
    time_historical_prices_last_updated: Option<u32>,
}

impl Default for PriceList {
    fn default() -> Self {
        Self::new()
    }
}

impl PriceList {
    /// Constructs an empty price list.
    #[must_use]
    pub fn new() -> Self {
        PriceList {
            current_price: None,
            daily_prices: Vec::new(),
            time_historical_prices_last_updated: None,
        }
    }

    /// Returns current price.
    #[must_use]
    pub fn current_price(&self) -> Option<Price> {
        self.current_price
    }

    /// Returns historical price data by day.
    #[must_use]
    pub fn daily_prices(&self) -> &[Price] {
        &self.daily_prices
    }

    /// Returns time historical prices were last updated.
    #[must_use]
    pub fn time_historical_prices_last_updated(&self) -> Option<u32> {
        self.time_historical_prices_last_updated
    }

    /// Sets the time historical prices were last updated.
    ///
    /// Recommended start time is the time the wallet's birthday block height was mined.
    pub fn set_start_time(&mut self, time_of_birthday: u32) {
        self.time_historical_prices_last_updated = Some(time_of_birthday);
    }

    /// Prunes historical price list to only retain prices for the days containing `transaction_times`.
    ///
    /// Will not remove prices above or equal to the `prune_below` threshold.
    pub fn prune(&mut self, transaction_times: Vec<u32>, prune_below: u32) {
        let mut relevant_days = HashSet::new();

        for transaction_time in transaction_times {
            for daily_price in self.daily_prices() {
                if daily_price.time > transaction_time {
                    assert!(daily_price.time - transaction_time < 60 * 60 * 24);
                    relevant_days.insert(daily_price.time);
                    break;
                }
            }
        }

        self.daily_prices
            .retain(|price| relevant_days.contains(&price.time) || price.time >= prune_below);
    }
}

/// The fetch is the only source of prices and it rejects non-finite values, so one in a file is
/// corruption.
fn read_price<R: Read>(mut reader: R) -> std::io::Result<Price> {
    let time = reader.read_u32::<LittleEndian>()?;
    let price_usd = reader.read_f32::<LittleEndian>()?;
    if !price_usd.is_finite() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("price at time {time} is not finite"),
        ));
    }
    Ok(Price { time, price_usd })
}

impl ReadableWriteable for PriceList {
    const VERSION: u8 = 0;

    fn read<R: Read>(mut reader: R, _input: ()) -> std::io::Result<Self> {
        Self::get_version(&mut reader)?;

        let time_last_updated = Optional::read(
            &mut reader,
            byteorder::ReadBytesExt::read_u32::<LittleEndian>,
        )?;
        let current_price = Optional::read(&mut reader, read_price)?;
        let daily_prices = Vector::read(&mut reader, |r| read_price(r))?;

        Ok(Self {
            current_price,
            daily_prices,
            time_historical_prices_last_updated: time_last_updated,
        })
    }

    fn write<W: Write>(&self, mut writer: W, _input: ()) -> std::io::Result<()> {
        writer.write_u8(Self::VERSION)?;

        Optional::write(
            &mut writer,
            self.time_historical_prices_last_updated(),
            byteorder::WriteBytesExt::write_u32::<LittleEndian>,
        )?;
        Optional::write(&mut writer, self.current_price(), |w, price| {
            w.write_u32::<LittleEndian>(price.time)?;
            w.write_f32::<LittleEndian>(price.price_usd)
        })?;
        Vector::write(&mut writer, self.daily_prices(), |w, price| {
            w.write_u32::<LittleEndian>(price.time)?;
            w.write_f32::<LittleEndian>(price.price_usd)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn price_list_bytes(current_price: f32, daily_price: f32) -> Vec<u8> {
        let mut out = vec![0, 0, 1];
        out.write_u32::<LittleEndian>(10).unwrap();
        out.write_f32::<LittleEndian>(current_price).unwrap();
        out.push(1);
        out.write_u32::<LittleEndian>(20).unwrap();
        out.write_f32::<LittleEndian>(daily_price).unwrap();
        out
    }

    #[test]
    fn finite_prices_round_trip() {
        let bytes = price_list_bytes(30.5, 31.25);
        let prices = PriceList::read(bytes.as_slice(), ()).unwrap();
        let mut written = Vec::new();
        prices.write(&mut written, ()).unwrap();
        assert_eq!(written, bytes);
    }

    #[test]
    fn non_finite_prices_are_rejected() {
        for (current, daily) in [(f32::NAN, 1.0), (1.0, f32::INFINITY)] {
            let bytes = price_list_bytes(current, daily);
            assert!(PriceList::read(bytes.as_slice(), ()).is_err());
        }
    }
}
