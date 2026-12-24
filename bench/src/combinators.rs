use std::hint::black_box;

use chumsky::prelude::*;
use pest::Parser as _;
use pest_derive::Parser;

#[derive(Parser)]
#[grammar = "http_grammars.pest"]
struct HttpPestParser;

#[inline]
const fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    )
}

#[inline]
const fn is_target_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f
}

#[inline]
const fn is_field_val_byte(b: u8) -> bool {
    b != b'\r' && b != b'\n'
}

// ---------------------------------------------------------------------------
// 1. nom 8.x parsers (HTTP/1.1 request head, URI/authority, Range header)
// ---------------------------------------------------------------------------

#[inline]
pub fn parse_nom_req(input: &[u8]) -> usize {
    use nom::branch::alt;
    use nom::bytes::complete::{tag, take_while, take_while1};
    use nom::IResult;
    use nom::Parser as _;

    fn header_line(i: &[u8]) -> IResult<&[u8], (&[u8], &[u8])> {
        let (i, name) = take_while1(is_tchar).parse(i)?;
        let (i, _) = tag(&b":"[..]).parse(i)?;
        let (i, _) = take_while(|b| b == b' ' || b == b'\t').parse(i)?;
        let (i, val) = take_while(is_field_val_byte).parse(i)?;
        let (i, _) = tag(&b"\r\n"[..]).parse(i)?;
        Ok((i, (name, val)))
    }

    let res: IResult<&[u8], usize> = (|| {
        let (i, method) = take_while1(is_tchar).parse(input)?;
        let (i, _) = tag(&b" "[..]).parse(i)?;
        let (i, target) = take_while1(is_target_byte).parse(i)?;
        let (i, _) = tag(&b" "[..]).parse(i)?;
        let (mut i, ver) = alt((tag(&b"HTTP/1.1"[..]), tag(&b"HTTP/1.0"[..]))).parse(i)?;
        let (next, _) = tag(&b"\r\n"[..]).parse(i)?;
        i = next;
        let _ = black_box((method, target, ver));
        let mut count = 0usize;
        while !i.starts_with(b"\r\n") {
            let (next, hdr) = header_line(i)?;
            let _ = black_box(hdr);
            count += 1;
            i = next;
        }
        let (i, _) = tag(&b"\r\n"[..]).parse(i)?;
        let consumed = input.len() - i.len();
        Ok((i, consumed + count))
    })();

    res.map_or(0, |(_, n)| n)
}

#[inline]
pub fn parse_nom_uri(input: &[u8]) -> usize {
    use nom::bytes::complete::{tag, take_while, take_while1};
    use nom::combinator::opt;
    use nom::IResult;
    use nom::Parser as _;

    type AuthParts<'a> = (&'a [u8], Option<&'a [u8]>);

    fn parse_auth(i: &[u8]) -> IResult<&[u8], AuthParts<'_>> {
        let (i, _) = opt((take_while1(|b: u8| !matches!(b, b'@' | b'/' | b'?' | b'#' | b' ' | b'\r' | b'\n')), tag(&b"@"[..]))).parse(i)?;
        let (i, host) = if i.first() == Some(&b'[') {
            let (i, _) = tag(&b"["[..]).parse(i)?;
            let (i, h) = take_while1(|b: u8| b != b']' && b != b'\r' && b != b'\n').parse(i)?;
            let (i, _) = tag(&b"]"[..]).parse(i)?;
            (i, h)
        } else {
            take_while1(|b: u8| !matches!(b, b'/' | b'?' | b'#' | b':' | b'@' | b' ' | b'\r' | b'\n')).parse(i)?
        };
        let (i, port) = opt((tag(&b":"[..]), take_while1(|b: u8| b.is_ascii_digit()))).parse(i)?;
        Ok((i, (host, port.map(|(_, p)| p))))
    }

    let res: IResult<&[u8], usize> = (|| {
        if input == b"*" {
            return Ok((&[][..], 1));
        }
        if input.first() == Some(&b'/') {
            let (i, path) = take_while1(|b: u8| !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')).parse(input)?;
            let (i, query) = opt((tag(&b"?"[..]), take_while(|b: u8| !matches!(b, b'#' | b' ' | b'\r' | b'\n')))).parse(i)?;
            if !i.is_empty() {
                return Err(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Eof)));
            }
            let _ = black_box((path, query));
            return Ok((i, input.len()));
        }
        if let Ok((i, (scheme, _))) = (take_while1::<_, _, nom::error::Error<&[u8]>>(|b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')), tag::<_, _, nom::error::Error<&[u8]>>(&b"://"[..])).parse(input)
        {
            let (i, auth) = parse_auth(i)?;
            let (i, path) = take_while(|b: u8| !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')).parse(i)?;
            let (i, query) = opt((tag(&b"?"[..]), take_while(|b: u8| !matches!(b, b'#' | b' ' | b'\r' | b'\n')))).parse(i)?;
            if !i.is_empty() {
                return Err(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Eof)));
            }
            let _ = black_box((scheme, auth, path, query));
            return Ok((i, input.len()));
        }
        let (i, auth) = parse_auth(input)?;
        if !i.is_empty() {
            return Err(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Eof)));
        }
        let _ = black_box(auth);
        Ok((i, input.len()))
    })();

    res.map_or(0, |(_, n)| n)
}

#[inline]
pub fn parse_nom_range(input: &[u8]) -> usize {
    use nom::bytes::complete::{tag, take_while, take_while1};
    use nom::combinator::opt;
    use nom::IResult;
    use nom::Parser as _;

    fn parse_spec(i: &[u8]) -> IResult<&[u8], (Option<u64>, Option<u64>)> {
        let (i, start) = opt(take_while1(|b: u8| b.is_ascii_digit())).parse(i)?;
        let (i, _) = tag(&b"-"[..]).parse(i)?;
        let (i, end) = opt(take_while1(|b: u8| b.is_ascii_digit())).parse(i)?;
        if start.is_none() && end.is_none() {
            return Err(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Digit)));
        }
        let s = start.and_then(|d| std::str::from_utf8(d).ok()?.parse::<u64>().ok());
        let e = end.and_then(|d| std::str::from_utf8(d).ok()?.parse::<u64>().ok());
        Ok((i, (s, e)))
    }

    let res: IResult<&[u8], usize> = (|| {
        let (mut i, _) = tag(&b"bytes="[..]).parse(input)?;
        let mut count = 0usize;
        loop {
            let (next, spec) = parse_spec(i)?;
            let _ = black_box(spec);
            count += 1;
            i = next;
            let (next, _) = take_while(|b| b == b' ' || b == b'\t').parse(i)?;
            if let Ok((after_comma, _)) = tag::<_, _, nom::error::Error<&[u8]>>(&b","[..]).parse(next) {
                let (after_ws, _) = take_while(|b| b == b' ' || b == b'\t').parse(after_comma)?;
                i = after_ws;
            } else {
                if !next.is_empty() {
                    return Err(nom::Err::Error(nom::error::Error::new(next, nom::error::ErrorKind::Eof)));
                }
                break;
            }
        }
        Ok((i, count))
    })();

    res.map_or(0, |(_, n)| n)
}

// ---------------------------------------------------------------------------
// 2. winnow 1.x parsers (HTTP/1.1 request head, URI/authority, Range header)
// ---------------------------------------------------------------------------

#[inline]
pub fn parse_winnow_req(mut input: &[u8]) -> usize {
    use winnow::combinator::alt;
    use winnow::error::EmptyError;
    use winnow::token::{literal, take_while};
    use winnow::Parser as _;

    let start_len = input.len();
    let res: Result<usize, EmptyError> = (|| {
        let method = take_while(1.., is_tchar).parse_next(&mut input)?;
        literal(b" ".as_slice()).parse_next(&mut input)?;
        let target = take_while(1.., is_target_byte).parse_next(&mut input)?;
        literal(b" ".as_slice()).parse_next(&mut input)?;
        let ver = alt((literal(b"HTTP/1.1".as_slice()), literal(b"HTTP/1.0".as_slice()))).parse_next(&mut input)?;
        literal(b"\r\n".as_slice()).parse_next(&mut input)?;
        let _ = black_box((method, target, ver));

        let mut count = 0usize;
        while !input.starts_with(b"\r\n") {
            let name = take_while(1.., is_tchar).parse_next(&mut input)?;
            literal(b":".as_slice()).parse_next(&mut input)?;
            take_while(0.., (b' ', b'\t')).parse_next(&mut input)?;
            let val = take_while(0.., is_field_val_byte).parse_next(&mut input)?;
            literal(b"\r\n".as_slice()).parse_next(&mut input)?;
            let _ = black_box((name, val));
            count += 1;
        }
        literal(b"\r\n".as_slice()).parse_next(&mut input)?;
        let consumed = start_len - input.len();
        Ok(consumed + count)
    })();

    res.unwrap_or(0)
}

#[inline]
pub fn parse_winnow_uri(mut input: &[u8]) -> usize {
    use winnow::combinator::opt;
    use winnow::error::EmptyError;
    use winnow::token::{literal, take_while};
    use winnow::Parser as _;

    fn parse_auth<'a>(input: &mut &'a [u8]) -> Result<(&'a [u8], Option<&'a [u8]>), EmptyError> {
        let _ = opt((take_while(1.., |b: u8| !matches!(b, b'@' | b'/' | b'?' | b'#' | b' ' | b'\r' | b'\n')), literal(b"@".as_slice()))).parse_next(input)?;
        let host = if input.first() == Some(&b'[') {
            literal(b"[".as_slice()).parse_next(input)?;
            let h = take_while(1.., |b: u8| b != b']' && b != b'\r' && b != b'\n').parse_next(input)?;
            literal(b"]".as_slice()).parse_next(input)?;
            h
        } else {
            take_while(1.., |b: u8| !matches!(b, b'/' | b'?' | b'#' | b':' | b'@' | b' ' | b'\r' | b'\n')).parse_next(input)?
        };
        let port = opt((literal(b":".as_slice()), take_while(1.., |b: u8| b.is_ascii_digit()))).parse_next(input)?;
        Ok((host, port.map(|(_, p)| p)))
    }

    let full_len = input.len();
    let res: Result<usize, EmptyError> = (|| {
        if input == b"*" {
            return Ok(1);
        }
        if input.first() == Some(&b'/') {
            let path = take_while(1.., |b: u8| !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')).parse_next(&mut input)?;
            let query = opt((literal(b"?".as_slice()), take_while(0.., |b: u8| !matches!(b, b'#' | b' ' | b'\r' | b'\n')))).parse_next(&mut input)?;
            if !input.is_empty() {
                return Err(EmptyError);
            }
            let _ = black_box((path, query));
            return Ok(full_len);
        }
        let mut probe = input;
        if let Ok((scheme, _)) = (take_while::<_, _, EmptyError>(1.., |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')), literal(b"://".as_slice())).parse_next(&mut probe) {
            input = probe;
            let auth = parse_auth(&mut input)?;
            let path = take_while(0.., |b: u8| !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')).parse_next(&mut input)?;
            let query = opt((literal(b"?".as_slice()), take_while(0.., |b: u8| !matches!(b, b'#' | b' ' | b'\r' | b'\n')))).parse_next(&mut input)?;
            if !input.is_empty() {
                return Err(EmptyError);
            }
            let _ = black_box((scheme, auth, path, query));
            return Ok(full_len);
        }
        let auth = parse_auth(&mut input)?;
        if !input.is_empty() {
            return Err(EmptyError);
        }
        let _ = black_box(auth);
        Ok(full_len)
    })();

    res.unwrap_or(0)
}

#[inline]
pub fn parse_winnow_range(mut input: &[u8]) -> usize {
    use winnow::combinator::opt;
    use winnow::error::EmptyError;
    use winnow::token::{literal, take_while};
    use winnow::Parser as _;

    let res: Result<usize, EmptyError> = (|| {
        literal(b"bytes=".as_slice()).parse_next(&mut input)?;
        let mut count = 0usize;
        loop {
            let start = opt(take_while(1.., |b: u8| b.is_ascii_digit())).parse_next(&mut input)?;
            literal(b"-".as_slice()).parse_next(&mut input)?;
            let end = opt(take_while(1.., |b: u8| b.is_ascii_digit())).parse_next(&mut input)?;
            if start.is_none() && end.is_none() {
                return Err(EmptyError);
            }
            let s = start.and_then(|d| std::str::from_utf8(d).ok()?.parse::<u64>().ok());
            let e = end.and_then(|d| std::str::from_utf8(d).ok()?.parse::<u64>().ok());
            let _ = black_box((s, e));
            count += 1;
            take_while(0.., (b' ', b'\t')).parse_next(&mut input)?;
            if literal::<_, _, EmptyError>(b",".as_slice()).parse_next(&mut input).is_ok() {
                take_while(0.., (b' ', b'\t')).parse_next(&mut input)?;
            } else {
                if !input.is_empty() {
                    return Err(EmptyError);
                }
                break;
            }
        }
        Ok(count)
    })();

    res.unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 3. pest 2.x PEG parsers (HTTP/1.1 request head, URI/authority, Range header)
// ---------------------------------------------------------------------------

#[inline]
pub fn parse_pest_req(input: &[u8]) -> usize {
    let Ok(text) = std::str::from_utf8(input) else { return 0 };
    let Ok(mut pairs) = HttpPestParser::parse(Rule::http_request, text) else { return 0 };
    let Some(req) = pairs.next() else { return 0 };
    let consumed = req.as_span().end();
    let mut headers = 0usize;
    for inner in req.into_inner() {
        if inner.as_rule() == Rule::header_field {
            headers += 1;
        }
    }
    consumed + headers
}

#[inline]
pub fn parse_pest_uri(input: &[u8]) -> usize {
    let Ok(text) = std::str::from_utf8(input) else { return 0 };
    match HttpPestParser::parse(Rule::uri_ref, text) {
        Ok(pairs) => {
            let _ = black_box(pairs);
            input.len()
        }
        Err(_) => 0,
    }
}

#[inline]
pub fn parse_pest_range(input: &[u8]) -> usize {
    let Ok(text) = std::str::from_utf8(input) else { return 0 };
    let Ok(mut pairs) = HttpPestParser::parse(Rule::range_header, text) else { return 0 };
    let Some(hdr) = pairs.next() else { return 0 };
    let mut count = 0usize;
    for inner in hdr.into_inner() {
        if inner.as_rule() == Rule::range_spec {
            count += 1;
        }
    }
    count
}

// ---------------------------------------------------------------------------
// 4. chumsky 1.0-alpha zero-copy slice parsers (HTTP/1.1, URI, Range)
// ---------------------------------------------------------------------------

#[inline]
fn chumsky_req_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    let tchar = any().filter(|&b: &u8| is_tchar(b));
    let method = tchar.repeated().at_least(1).to_slice();
    let target = any().filter(|&b: &u8| is_target_byte(b)).repeated().at_least(1).to_slice();
    let version = just(b"HTTP/1.1").or(just(b"HTTP/1.0"));
    let req_line = method.then_ignore(just(b' ')).then(target).then_ignore(just(b' ')).then(version).then_ignore(just(b"\r\n"));

    let ows = one_of(b" \t").repeated();
    let hname = tchar.repeated().at_least(1).to_slice();
    let hval = any().filter(|&b: &u8| is_field_val_byte(b)).repeated().to_slice();
    let header = hname.then_ignore(just(b':')).then_ignore(ows).then(hval).then_ignore(just(b"\r\n"));

    req_line.then(header.repeated().count()).then_ignore(just(b"\r\n")).map_with(|(rl, count), e| {
        let _ = black_box(rl);
        let span: SimpleSpan = e.span();
        span.end + count
    })
}

#[inline]
pub fn parse_chumsky_req(input: &[u8]) -> usize {
    chumsky_req_parser().parse(input).into_result().unwrap_or(0)
}

#[inline]
fn chumsky_uri_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    let userinfo = any().filter(|&b: &u8| !matches!(b, b'@' | b'/' | b'?' | b'#' | b' ' | b'\r' | b'\n')).repeated().at_least(1).to_slice().then_ignore(just(b'@'));
    let ipv6 = just(b'[').ignore_then(any().filter(|&b: &u8| b != b']' && b != b'\r' && b != b'\n').repeated().at_least(1).to_slice()).then_ignore(just(b']'));
    let reg_host = any().filter(|&b: &u8| !matches!(b, b'/' | b'?' | b'#' | b':' | b'@' | b' ' | b'\r' | b'\n')).repeated().at_least(1).to_slice();
    let port = just(b':').ignore_then(any().filter(|b: &u8| b.is_ascii_digit()).repeated().at_least(1).to_slice());
    let authority = userinfo.or_not().then(ipv6.or(reg_host)).then(port.or_not()).to_slice();

    let scheme = any().filter(|b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')).repeated().at_least(1).to_slice();
    let path = any().filter(|&b: &u8| !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')).repeated().to_slice();
    let query = just(b'?').ignore_then(any().filter(|&b: &u8| !matches!(b, b'#' | b' ' | b'\r' | b'\n')).repeated().to_slice());

    let abs = scheme.then_ignore(just(b"://")).then(authority).then(path).then(query.or_not()).to_slice();
    let origin = just(b'/').then(path).then(query.or_not()).to_slice();
    let asterisk = just(b"*").to_slice();

    abs.or(origin).or(asterisk).or(authority).then_ignore(end()).map(<[u8]>::len)
}

#[inline]
pub fn parse_chumsky_uri(input: &[u8]) -> usize {
    chumsky_uri_parser().parse(input).into_result().unwrap_or(0)
}

#[inline]
fn chumsky_range_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    let digits = any().filter(|b: &u8| b.is_ascii_digit()).repeated().at_least(1).to_slice();
    let ows = one_of(b" \t").repeated();
    let spec_full = digits.then_ignore(just(b'-')).then(digits.or_not()).map(|(s, e)| {
        let _ = black_box((s, e));
        1usize
    });
    let spec_suffix = just(b'-').ignore_then(digits).map(|e| {
        let _ = black_box(e);
        1usize
    });
    let spec = spec_full.or(spec_suffix);
    let sep = ows.then_ignore(just(b',')).then_ignore(ows);

    just(b"bytes=").ignore_then(spec.then(sep.ignore_then(spec).repeated().count())).then_ignore(end()).map(|(first, rest)| first + rest)
}

#[inline]
pub fn parse_chumsky_range(input: &[u8]) -> usize {
    chumsky_range_parser().parse(input).into_result().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_http_request_payloads, parse_marb_normal};

    #[test]
    fn combinator_req_parsers_agree_with_marbhttp() {
        let mut out = marbhttp_header::span::Request::default();
        for (name, payload) in build_http_request_payloads("med", true) {
            let expected = parse_marb_normal(&payload, &mut out);
            assert_eq!(parse_nom_req(&payload), expected, "nom mismatch on {name}");
            assert_eq!(parse_winnow_req(&payload), expected, "winnow mismatch on {name}");
            assert_eq!(parse_pest_req(&payload), expected, "pest mismatch on {name}");
            assert_eq!(parse_chumsky_req(&payload), expected, "chumsky mismatch on {name}");
        }
    }

    #[test]
    fn combinator_uri_parsers_agree_with_marbhttp() {
        let cases: &[&[u8]] = &[b"/v1/items/42?sort=desc&limit=50", b"https://api.example.com:8443/v1/items?a=1&b=2", b"http://[2001:db8::1]:8080/health?check=full", b"cdn.example.com:443", b"*"];
        for &uri in cases {
            assert!(marbhttp_header_secure::uri::parse_target_bytes(uri).is_ok());
            assert_eq!(parse_nom_uri(uri), uri.len(), "nom uri");
            assert_eq!(parse_winnow_uri(uri), uri.len(), "winnow uri");
            assert_eq!(parse_pest_uri(uri), uri.len(), "pest uri");
            assert_eq!(parse_chumsky_uri(uri), uri.len(), "chumsky uri");
        }
    }

    #[test]
    fn combinator_range_parsers_agree_with_marbhttp() {
        let val = b"bytes=0-499, 500-999, 1000-1499";
        let mut specs = [marbhttp_header::range::ByteRangeSpec::From(0); 8];
        let expected = marbhttp_header::range::parse_byte_ranges_into(val, &mut specs).unwrap();
        assert_eq!(expected, 3);
        assert_eq!(parse_nom_range(val), expected);
        assert_eq!(parse_winnow_range(val), expected);
        assert_eq!(parse_pest_range(val), expected);
        assert_eq!(parse_chumsky_range(val), expected);
    }
}
