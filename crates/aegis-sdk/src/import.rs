//! Reads log files. Every file is treated as hostile.

use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
};

use aegis_core::{Event, hex};
use evtx::{EvtxParser, ParserSettings};
use sha2::{Digest, Sha256};

use crate::{Error, Limits, files::has_extension, normalize};

pub(crate) const EXTENSIONS: &[&str] = &["evtx", "jsonl", "ndjson"];
const EVTX_MAGIC: &[u8] = b"ElfFile\0";

pub(crate) struct FileInfo {
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
}

/// What a reader hands over: an event, or why a record could not be read.
pub(crate) type Record = Result<Event, String>;

/// Reads one file. `check` is called often so the caller can stop the scan.
pub(crate) fn read(
    path: &Path,
    source: usize,
    limits: &Limits,
    check: &dyn Fn() -> Result<(), Error>,
    accept: &mut dyn FnMut(Record) -> Result<(), Error>,
) -> Result<FileInfo, Error> {
    let mut file = File::open(path).map_err(Error::io(path))?;
    let bytes = file.metadata().map_err(Error::io(path))?.len();
    if bytes > limits.max_file_bytes {
        return Err(Error::BadFile {
            path: path.to_owned(),
            message: format!(
                "the file has {bytes} bytes, more than the limit of {}",
                limits.max_file_bytes
            ),
        });
    }
    let mut magic = Vec::new();
    (&mut file)
        .take(EVTX_MAGIC.len() as u64)
        .read_to_end(&mut magic)
        .map_err(Error::io(path))?;
    let is_evtx = magic == EVTX_MAGIC;
    if !is_evtx {
        if has_extension(path, &["evtx"]) {
            return Err(Error::BadFile {
                path: path.to_owned(),
                message: "this is not a Windows event log, or it is damaged".to_owned(),
            });
        }
        if !has_extension(path, EXTENSIONS) {
            return Err(Error::UnsupportedFile(path.to_owned()));
        }
    }
    // Fingerprint and events come from the same open file.
    let sha256 = fingerprint(path, &mut file, check)?;
    file.seek(SeekFrom::Start(0)).map_err(Error::io(path))?;
    if is_evtx {
        read_evtx(path, file, source, check, accept)?;
    } else {
        read_lines(path, BufReader::new(file), source, limits, check, accept)?;
    }
    Ok(FileInfo { bytes, sha256 })
}

fn fingerprint(
    path: &Path,
    file: &mut File,
    check: &dyn Fn() -> Result<(), Error>,
) -> Result<String, Error> {
    file.seek(SeekFrom::Start(0)).map_err(Error::io(path))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        check()?;
        let read = file.read(&mut buffer).map_err(Error::io(path))?;
        if read == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        hasher.update(&buffer[..read]);
    }
}

fn read_evtx(
    path: &Path,
    file: File,
    source: usize,
    check: &dyn Fn() -> Result<(), Error>,
    accept: &mut dyn FnMut(Record) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut parser = EvtxParser::from_read_seek(BufReader::new(file))
        .map_err(|e| Error::BadFile {
            path: path.to_owned(),
            message: format!("the event log could not be opened: {e}"),
        })?
        .with_configuration(ParserSettings::new().num_threads(1));
    for record in parser.records_json_value() {
        check()?;
        accept(match record {
            Ok(record) => normalize::event(&record.data, source, record.event_record_id)
                .map_err(|e| format!("record {}: {e}", record.event_record_id)),
            Err(error) => Err(error.to_string()),
        })?;
    }
    Ok(())
}

fn read_lines(
    path: &Path,
    mut reader: impl BufRead,
    source: usize,
    limits: &Limits,
    check: &dyn Fn() -> Result<(), Error>,
    accept: &mut dyn FnMut(Record) -> Result<(), Error>,
) -> Result<(), Error> {
    let max = limits.max_record_bytes;
    let mut buffer = Vec::new();
    let mut line = 0_u64;
    loop {
        check()?;
        buffer.clear();
        let read = (&mut reader)
            .take(max as u64 + 1)
            .read_until(b'\n', &mut buffer)
            .map_err(Error::io(path))?;
        if read == 0 {
            return Ok(());
        }
        line += 1;
        if read > max && buffer.last() != Some(&b'\n') {
            skip_line(path, &mut reader, check)?;
            accept(Err(format!("line {line}: longer than {max} bytes")))?;
            continue;
        }
        let mut text = buffer.trim_ascii();
        if line == 1 {
            text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
        }
        if text.is_empty() {
            continue;
        }
        accept(
            serde_json::from_slice(text)
                .map_err(|e| format!("line {line}: {e}"))
                .and_then(|value| {
                    normalize::event(&value, source, line).map_err(|e| format!("line {line}: {e}"))
                }),
        )?;
    }
}

fn skip_line(
    path: &Path,
    reader: &mut impl BufRead,
    check: &dyn Fn() -> Result<(), Error>,
) -> Result<(), Error> {
    loop {
        check()?;
        let available = reader.fill_buf().map_err(Error::io(path))?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(end) = available.iter().position(|b| *b == b'\n') {
            reader.consume(end + 1);
            return Ok(());
        }
        let length = available.len();
        reader.consume(length);
    }
}
