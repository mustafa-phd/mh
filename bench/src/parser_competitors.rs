use crate::is_tchar;
use chumsky::prelude::*;
use pest::Parser as _;
use pest_derive::Parser;
use std::hint::black_box;

#[derive(Parser)]
#[grammar = "http1_request.pest"]
struct Http1PestParser;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRequest<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: u8,
    pub header_count: usize,
    pub consumed: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedResponse<'a> {
    pub version: u8,
    pub code: u16,
    pub reason: &'a [u8],
    pub header_count: usize,
    pub consumed: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUri<'a> {
    pub scheme: Option<&'a [u8]>,
    pub host: Option<&'a [u8]>,
    pub port: Option<u16>,
    pub path: Option<&'a [u8]>,
    pub query: Option<&'a [u8]>,
}
pub type ParsedRangeSpec = (Option<u64>, Option<u64>);
type HeaderSlicePair<'a> = (&'a [u8], &'a [u8]);
type ParsedRequestWithHeaders<'a> = (ParsedRequest<'a>, Vec<HeaderSlicePair<'a>>);
type ParsedResponseWithHeaders<'a> = (ParsedResponse<'a>, Vec<HeaderSlicePair<'a>>);
#[inline]
fn parse_u16_bytes(b: &[u8]) -> Option<u16> {
    std::str::from_utf8(b).ok()?.parse::<u16>().ok()
}
#[inline]
fn non_empty_slice(b: &[u8]) -> Option<&[u8]> {
    (!b.is_empty()).then_some(b)
}
#[inline]
const fn is_target(b: u8) -> bool {
    b >= 0x21 && b <= 0x7e
}
#[inline]
const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}
#[inline]
fn trim_trailing_ows(mut v: &[u8]) -> &[u8] {
    while let Some(&last) = v.last() {
        if is_ows(last) {
            v = &v[..v.len() - 1];
        } else {
            break;
        }
    }
    v
}
#[inline]
const fn is_not_crlf(b: u8) -> bool {
    b != b'\r' && b != b'\n'
}
#[inline]
const fn is_userinfo(b: u8) -> bool {
    !matches!(b, b'@' | b'/' | b'?' | b'#' | b' ' | b'\r' | b'\n')
}
#[inline]
const fn is_ipv6(b: u8) -> bool {
    b != b']' && b != b'\r' && b != b'\n'
}
#[inline]
const fn is_reg_host(b: u8) -> bool {
    !matches!(b, b'/' | b'?' | b'#' | b':' | b'@' | b' ' | b'\r' | b'\n')
}
#[inline]
const fn is_scheme(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}
#[inline]
const fn is_path(b: u8) -> bool {
    !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')
}
#[inline]
const fn is_query(b: u8) -> bool {
    !matches!(b, b'#' | b' ' | b'\r' | b'\n')
}
#[inline]
fn score_req(r: Option<ParsedRequest<'_>>) -> usize {
    r.map_or(0, |r| {
        let _ = black_box((r.method, r.target, r.version));
        r.consumed + r.header_count
    })
}
#[inline]
fn parse_u64_opt(d: Option<&[u8]>) -> Option<u64> {
    d.and_then(|b| std::str::from_utf8(b).ok()?.parse::<u64>().ok())
}
mod nom_impl {
    use super::{
        is_ipv6, is_not_crlf, is_ows, is_path, is_query, is_reg_host, is_scheme, is_target, is_tchar, is_userinfo, non_empty_slice, parse_u16_bytes, parse_u64_opt, score_req, trim_trailing_ows, ParsedRangeSpec,
        ParsedRequest, ParsedResponse, ParsedResponseWithHeaders, ParsedUri,
    };
    use nom::{
        branch::alt,
        bytes::complete::{tag, take_while, take_while1, take_while_m_n},
        combinator::{opt, value},
        error::{Error, ErrorKind},
        multi::fold_many0,
        IResult, Parser as _,
    };
    use std::hint::black_box;

    type E<'a> = (&'a [u8], ErrorKind);

    fn skip_leading_crlf(input: &[u8]) -> IResult<&[u8], (), E<'_>> {
        fold_many0(tag(&b"\r\n"[..]), || (), |_, _| ()).parse(input)
    }

    pub(super) fn parse_nom(input: &[u8]) -> Option<ParsedRequest<'_>> {
        fn hdr(i: &[u8]) -> IResult<&[u8], (&[u8], &[u8]), E<'_>> {
            let (i, (n, _, _, v, _)) = (take_while1(is_tchar), tag(&b":"[..]), take_while(is_ows), take_while(is_not_crlf), tag(&b"\r\n"[..])).parse(i)?;
            Ok((i, (n, v)))
        }
        (|| -> IResult<&[u8], ParsedRequest<'_>, E<'_>> {
            let (i, ()) = skip_leading_crlf(input)?;
            let (i, (method, _, target, _, version, _)) =
                (take_while1(is_tchar), tag(&b" "[..]), take_while1(is_target), tag(&b" HTTP/1."[..]), alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))), tag(&b"\r\n"[..])).parse(i)?;
            let (i, header_count) = fold_many0(
                hdr,
                || 0usize,
                |acc, p| {
                    let _ = black_box(p);
                    acc + 1
                },
            )
            .parse(i)?;
            let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
            Ok((rest, ParsedRequest { method, target, version, header_count, consumed: input.len() - rest.len() }))
        })()
        .ok()
        .map(|(_, p)| p)
    }

    pub(super) fn parse_nom_with_headers(input: &[u8]) -> Option<super::ParsedRequestWithHeaders<'_>> {
        fn hdr(i: &[u8]) -> IResult<&[u8], super::HeaderSlicePair<'_>, E<'_>> {
            let (i, (n, _, _, v, _)) = (take_while1(is_tchar), tag(&b":"[..]), take_while(is_ows), take_while(is_not_crlf), tag(&b"\r\n"[..])).parse(i)?;
            Ok((i, (n, trim_trailing_ows(v))))
        }
        (|| -> IResult<&[u8], super::ParsedRequestWithHeaders<'_>, E<'_>> {
            let (i, ()) = skip_leading_crlf(input)?;
            let (i, (method, _, target, _, version, _)) =
                (take_while1(is_tchar), tag(&b" "[..]), take_while1(is_target), tag(&b" HTTP/1."[..]), alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))), tag(&b"\r\n"[..])).parse(i)?;
            let (i, headers) = fold_many0(hdr, Vec::new, |mut acc, p| {
                acc.push(p);
                acc
            })
            .parse(i)?;
            let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
            let header_count = headers.len();
            Ok((rest, (ParsedRequest { method, target, version, header_count, consumed: input.len() - rest.len() }, headers)))
        })()
        .ok()
        .map(|(_, p)| p)
    }

    pub(super) fn parse_nom_response_with_headers(input: &[u8]) -> Option<ParsedResponseWithHeaders<'_>> {
        fn hdr(i: &[u8]) -> IResult<&[u8], super::HeaderSlicePair<'_>, E<'_>> {
            let (i, (n, _, _, v, _)) = (take_while1(is_tchar), tag(&b":"[..]), take_while(is_ows), take_while(is_not_crlf), tag(&b"\r\n"[..])).parse(i)?;
            Ok((i, (n, trim_trailing_ows(v))))
        }
        (|| -> IResult<&[u8], ParsedResponseWithHeaders<'_>, E<'_>> {
            let (i, ()) = skip_leading_crlf(input)?;
            let (i, (_, version, _, code_bytes, reason_opt, _)) = (
                tag(&b"HTTP/1."[..]),
                alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))),
                tag(&b" "[..]),
                take_while_m_n(3, 3, |b: u8| b.is_ascii_digit()),
                opt((tag(&b" "[..]), take_while(is_not_crlf))),
                tag(&b"\r\n"[..]),
            )
                .parse(i)?;
            let code = parse_u16_bytes(code_bytes).ok_or(nom::Err::Error((i, ErrorKind::Digit)))?;
            let reason = reason_opt.map_or(&b""[..], |(_, r)| r);
            let (i, headers) = fold_many0(hdr, Vec::new, |mut acc, p| {
                acc.push(p);
                acc
            })
            .parse(i)?;
            let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
            let header_count = headers.len();
            Ok((rest, (ParsedResponse { version, code, reason, header_count, consumed: input.len() - rest.len() }, headers)))
        })()
        .ok()
        .map(|(_, p)| p)
    }

    #[inline]
    pub fn bench_nom(input: &[u8]) -> usize {
        score_req(parse_nom(input))
    }

    pub(super) fn parse_nom_uri_fields(input: &[u8]) -> Option<ParsedUri<'_>> {
        type HostPort<'a> = (&'a [u8], Option<u16>);
        fn auth(i: &[u8]) -> IResult<&[u8], HostPort<'_>> {
            let (i, _) = opt((take_while1(is_userinfo), tag(&b"@"[..]))).parse(i)?;
            let (i, h) = if i.first() == Some(&b'[') { (tag(&b"["[..]), take_while1(is_ipv6), tag(&b"]"[..])).parse(i).map(|(r, (_, h, _))| (r, h))? } else { take_while1(is_reg_host).parse(i)? };
            let (i, p) = opt((tag(&b":"[..]), take_while1(|b: u8| b.is_ascii_digit()))).parse(i)?;
            let port = match p {
                Some((_, pb)) => Some(parse_u16_bytes(pb).ok_or_else(|| nom::Err::Error(Error::new(pb, ErrorKind::Digit)))?),
                None => None,
            };
            Ok((i, (h, port)))
        }
        fn eof<'a>(i: &'a [u8], u: ParsedUri<'a>) -> IResult<&'a [u8], ParsedUri<'a>> {
            if i.is_empty() {
                Ok((i, u))
            } else {
                Err(nom::Err::Error(Error::new(i, ErrorKind::Eof)))
            }
        }
        (|| -> IResult<&[u8], ParsedUri<'_>> {
            if input == b"*" {
                return Ok((&[][..], ParsedUri { scheme: None, host: None, port: None, path: None, query: None }));
            }
            if input.first() == Some(&b'/') {
                let (i, (p, q)) = (take_while1(is_path), opt((tag(&b"?"[..]), take_while(is_query)))).parse(input)?;
                return eof(i, ParsedUri { scheme: None, host: None, port: None, path: Some(p), query: q.map(|(_, q)| q) });
            }
            if let Ok((i, (sc, _))) = (take_while1::<_, _, Error<&[u8]>>(is_scheme), tag::<_, _, Error<&[u8]>>(&b"://"[..])).parse(input) {
                let (i, ((host, port), p, q)) = (auth, take_while(is_path), opt((tag(&b"?"[..]), take_while(is_query)))).parse(i)?;
                return eof(i, ParsedUri { scheme: Some(sc), host: Some(host), port, path: non_empty_slice(p), query: q.map(|(_, q)| q) });
            }
            let (i, (host, port)) = auth(input)?;
            eof(i, ParsedUri { scheme: None, host: Some(host), port, path: None, query: None })
        })()
        .ok()
        .map(|(_, u)| u)
    }

    #[inline]
    pub fn parse_nom_uri(input: &[u8]) -> usize {
        parse_nom_uri_fields(input).map_or(0, |u| {
            let _ = black_box(u);
            input.len()
        })
    }

    pub(super) fn parse_nom_range_specs(input: &[u8]) -> Option<Vec<ParsedRangeSpec>> {
        (|| -> IResult<&[u8], Vec<ParsedRangeSpec>> {
            let (mut i, mut specs) = (tag(&b"bytes="[..]).parse(input)?.0, Vec::new());
            loop {
                let (n, (s, _, e)) = (opt(take_while1(|b: u8| b.is_ascii_digit())), tag(&b"-"[..]), opt(take_while1(|b: u8| b.is_ascii_digit()))).parse(i)?;
                if s.is_none() && e.is_none() {
                    return Err(nom::Err::Error(Error::new(n, ErrorKind::Digit)));
                }
                let sp = match s {
                    Some(b) => Some(parse_u64_opt(Some(b)).ok_or_else(|| nom::Err::Error(Error::new(b, ErrorKind::Digit)))?),
                    None => None,
                };
                let ep = match e {
                    Some(b) => Some(parse_u64_opt(Some(b)).ok_or_else(|| nom::Err::Error(Error::new(b, ErrorKind::Digit)))?),
                    None => None,
                };
                specs.push((sp, ep));
                let (n, _) = take_while(is_ows).parse(n)?;
                if let Ok((a, _)) = tag::<_, _, Error<&[u8]>>(&b","[..]).parse(n) {
                    i = take_while(is_ows).parse(a)?.0;
                } else if !n.is_empty() {
                    return Err(nom::Err::Error(Error::new(n, ErrorKind::Eof)));
                } else {
                    break;
                }
            }
            Ok((i, specs))
        })()
        .ok()
        .map(|(_, specs)| specs)
    }

    #[inline]
    pub fn parse_nom_range(input: &[u8]) -> usize {
        parse_nom_range_specs(input).map_or(0, |specs| {
            let len = specs.len();
            let _ = black_box(specs);
            len
        })
    }
}
pub use nom_impl::{bench_nom, parse_nom_range, parse_nom_uri};

mod winnow_impl {
    use super::{
        is_ipv6, is_not_crlf, is_ows, is_path, is_query, is_reg_host, is_scheme, is_target, is_tchar, is_userinfo, non_empty_slice, parse_u16_bytes, parse_u64_opt, score_req, trim_trailing_ows, ParsedRangeSpec,
        ParsedRequest, ParsedResponse, ParsedResponseWithHeaders, ParsedUri,
    };
    use std::hint::black_box;
    use winnow::{
        combinator::{alt, opt, repeat},
        error::EmptyError,
        token::{literal, take_while},
        ModalResult, Parser as _,
    };

    fn skip_leading_crlf(s: &mut &[u8]) -> ModalResult<(), EmptyError> {
        repeat(0.., literal(b"\r\n")).parse_next(s)
    }

    pub(super) fn parse_winnow(input: &[u8]) -> Option<ParsedRequest<'_>> {
        fn hdr<'a>(i: &mut &'a [u8]) -> ModalResult<(&'a [u8], &'a [u8]), EmptyError> {
            let (n, _, _, v, _) = (take_while(1.., is_tchar), literal(b":"), take_while(0.., is_ows), take_while(0.., is_not_crlf), literal(b"\r\n")).parse_next(i)?;
            Ok((n, v))
        }
        let mut s = input;
        (|| -> ModalResult<ParsedRequest<'_>, EmptyError> {
            skip_leading_crlf(&mut s)?;
            let (method, _, target, _, version, _) =
                (take_while(1.., is_tchar), literal(b" "), take_while(1.., is_target), literal(b" HTTP/1."), alt((literal(b"0").value(0u8), literal(b"1").value(1u8))), literal(b"\r\n")).parse_next(&mut s)?;
            let header_count: usize = repeat(0.., hdr)
                .fold(
                    || 0usize,
                    |acc, p| {
                        let _ = black_box(p);
                        acc + 1
                    },
                )
                .parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            Ok(ParsedRequest { method, target, version, header_count, consumed: input.len() - s.len() })
        })()
        .ok()
    }

    pub(super) fn parse_winnow_with_headers(input: &[u8]) -> Option<super::ParsedRequestWithHeaders<'_>> {
        fn hdr<'a>(i: &mut &'a [u8]) -> ModalResult<super::HeaderSlicePair<'a>, EmptyError> {
            let (n, _, _, v, _) = (take_while(1.., is_tchar), literal(b":"), take_while(0.., is_ows), take_while(0.., is_not_crlf), literal(b"\r\n")).parse_next(i)?;
            Ok((n, trim_trailing_ows(v)))
        }
        let mut s = input;
        (|| -> ModalResult<super::ParsedRequestWithHeaders<'_>, EmptyError> {
            skip_leading_crlf(&mut s)?;
            let (method, _, target, _, version, _) =
                (take_while(1.., is_tchar), literal(b" "), take_while(1.., is_target), literal(b" HTTP/1."), alt((literal(b"0").value(0u8), literal(b"1").value(1u8))), literal(b"\r\n")).parse_next(&mut s)?;
            let headers: Vec<(&[u8], &[u8])> = repeat(0.., hdr).parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            let header_count = headers.len();
            Ok((ParsedRequest { method, target, version, header_count, consumed: input.len() - s.len() }, headers))
        })()
        .ok()
    }

    pub(super) fn parse_winnow_response_with_headers(input: &[u8]) -> Option<ParsedResponseWithHeaders<'_>> {
        fn hdr<'a>(i: &mut &'a [u8]) -> ModalResult<super::HeaderSlicePair<'a>, EmptyError> {
            let (n, _, _, v, _) = (take_while(1.., is_tchar), literal(b":"), take_while(0.., is_ows), take_while(0.., is_not_crlf), literal(b"\r\n")).parse_next(i)?;
            Ok((n, trim_trailing_ows(v)))
        }
        let mut s = input;
        (|| -> ModalResult<ParsedResponseWithHeaders<'_>, EmptyError> {
            skip_leading_crlf(&mut s)?;
            let (_, version, _, code_bytes, reason_opt, _) = (
                literal(b"HTTP/1."),
                alt((literal(b"0").value(0u8), literal(b"1").value(1u8))),
                literal(b" "),
                take_while(3..=3, |b: u8| b.is_ascii_digit()),
                opt((literal(b" "), take_while(0.., is_not_crlf))),
                literal(b"\r\n"),
            )
                .parse_next(&mut s)?;
            let code = parse_u16_bytes(code_bytes).ok_or(winnow::error::ErrMode::Backtrack(EmptyError))?;
            let reason = reason_opt.map_or(&b""[..], |(_, r)| r);
            let headers: Vec<(&[u8], &[u8])> = repeat(0.., hdr).parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            let header_count = headers.len();
            Ok((ParsedResponse { version, code, reason, header_count, consumed: input.len() - s.len() }, headers))
        })()
        .ok()
    }

    #[inline]
    pub fn bench_winnow(input: &[u8]) -> usize {
        score_req(parse_winnow(input))
    }

    pub(super) fn parse_winnow_uri_fields(mut input: &[u8]) -> Option<ParsedUri<'_>> {
        fn auth<'a>(i: &mut &'a [u8]) -> Result<(&'a [u8], Option<u16>), EmptyError> {
            let _ = opt((take_while(1.., is_userinfo), literal(b"@".as_slice()))).parse_next(i)?;
            let h = if i.first() == Some(&b'[') { (literal(b"[".as_slice()), take_while(1.., is_ipv6), literal(b"]".as_slice())).parse_next(i)?.1 } else { take_while(1.., is_reg_host).parse_next(i)? };
            let p = opt((literal(b":".as_slice()), take_while(1.., |b: u8| b.is_ascii_digit()))).parse_next(i)?;
            let port = match p {
                Some((_, pb)) => Some(parse_u16_bytes(pb).ok_or(EmptyError)?),
                None => None,
            };
            Ok((h, port))
        }
        fn eof<'a>(i: &'a [u8], u: ParsedUri<'a>) -> Result<ParsedUri<'a>, EmptyError> {
            if i.is_empty() {
                Ok(u)
            } else {
                Err(EmptyError)
            }
        }
        (|| -> Result<ParsedUri<'_>, EmptyError> {
            if input == b"*" {
                return Ok(ParsedUri { scheme: None, host: None, port: None, path: None, query: None });
            }
            if input.first() == Some(&b'/') {
                let (p, q) = (take_while(1.., is_path), opt((literal(b"?".as_slice()), take_while(0.., is_query)))).parse_next(&mut input)?;
                return eof(input, ParsedUri { scheme: None, host: None, port: None, path: Some(p), query: q.map(|(_, q)| q) });
            }
            let mut probe = input;
            if let Ok((sc, _)) = (take_while::<_, _, EmptyError>(1.., is_scheme), literal(b"://".as_slice())).parse_next(&mut probe) {
                input = probe;
                let ((host, port), p, q) = (auth, take_while(0.., is_path), opt((literal(b"?".as_slice()), take_while(0.., is_query)))).parse_next(&mut input)?;
                return eof(input, ParsedUri { scheme: Some(sc), host: Some(host), port, path: non_empty_slice(p), query: q.map(|(_, q)| q) });
            }
            let (host, port) = auth(&mut input)?;
            eof(input, ParsedUri { scheme: None, host: Some(host), port, path: None, query: None })
        })()
        .ok()
    }

    #[inline]
    pub fn parse_winnow_uri(input: &[u8]) -> usize {
        parse_winnow_uri_fields(input).map_or(0, |u| {
            let _ = black_box(u);
            input.len()
        })
    }

    pub(super) fn parse_winnow_range_specs(mut input: &[u8]) -> Option<Vec<ParsedRangeSpec>> {
        (|| -> Result<Vec<ParsedRangeSpec>, EmptyError> {
            literal(b"bytes=".as_slice()).parse_next(&mut input)?;
            let mut specs = Vec::new();
            loop {
                let (s, _, e) = (opt(take_while(1.., |b: u8| b.is_ascii_digit())), literal(b"-".as_slice()), opt(take_while(1.., |b: u8| b.is_ascii_digit()))).parse_next(&mut input)?;
                if s.is_none() && e.is_none() {
                    return Err(EmptyError);
                }
                let sp = match s {
                    Some(b) => Some(parse_u64_opt(Some(b)).ok_or(EmptyError)?),
                    None => None,
                };
                let ep = match e {
                    Some(b) => Some(parse_u64_opt(Some(b)).ok_or(EmptyError)?),
                    None => None,
                };
                specs.push((sp, ep));
                take_while(0.., is_ows).parse_next(&mut input)?;
                if literal::<_, _, EmptyError>(b",".as_slice()).parse_next(&mut input).is_ok() {
                    take_while(0.., is_ows).parse_next(&mut input)?;
                } else if !input.is_empty() {
                    return Err(EmptyError);
                } else {
                    break;
                }
            }
            Ok(specs)
        })()
        .ok()
    }

    #[inline]
    pub fn parse_winnow_range(input: &[u8]) -> usize {
        parse_winnow_range_specs(input).map_or(0, |specs| {
            let len = specs.len();
            let _ = black_box(specs);
            len
        })
    }
}
pub use winnow_impl::{bench_winnow, parse_winnow_range, parse_winnow_uri};
fn parse_pest(input: &[u8]) -> Option<ParsedRequest<'_>> {
    let req = Http1PestParser::parse(Rule::request, std::str::from_utf8(input).ok()?).ok()?.next()?;
    let (consumed, mut method, mut target, mut version, mut header_count) = (req.as_span().end(), &b""[..], &b""[..], 0u8, 0usize);
    for inner in req.into_inner() {
        match inner.as_rule() {
            Rule::request_line => {
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::method => method = p.as_str().as_bytes(),
                        Rule::target => target = p.as_str().as_bytes(),
                        Rule::version => version = u8::from(p.as_str() == "1"),
                        _ => {}
                    }
                }
            }
            Rule::header => {
                let _ = black_box(inner.as_span());
                header_count += 1;
            }
            _ => {}
        }
    }
    Some(ParsedRequest { method, target, version, header_count, consumed })
}
fn parse_pest_with_headers(input: &[u8]) -> Option<ParsedRequestWithHeaders<'_>> {
    let req = Http1PestParser::parse(Rule::request, std::str::from_utf8(input).ok()?).ok()?.next()?;
    let (consumed, mut method, mut target, mut version, mut headers) = (req.as_span().end(), &b""[..], &b""[..], 0u8, Vec::new());
    for inner in req.into_inner() {
        match inner.as_rule() {
            Rule::request_line => {
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::method => method = p.as_str().as_bytes(),
                        Rule::target => target = p.as_str().as_bytes(),
                        Rule::version => version = u8::from(p.as_str() == "1"),
                        _ => {}
                    }
                }
            }
            Rule::header => {
                let (mut name, mut val) = (&b""[..], &b""[..]);
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::header_name => name = p.as_str().as_bytes(),
                        Rule::header_value => val = trim_trailing_ows(p.as_str().as_bytes()),
                        _ => {}
                    }
                }
                headers.push((name, val));
            }
            _ => {}
        }
    }
    let header_count = headers.len();
    Some((ParsedRequest { method, target, version, header_count, consumed }, headers))
}
fn parse_pest_response_with_headers(input: &[u8]) -> Option<ParsedResponseWithHeaders<'_>> {
    let resp = Http1PestParser::parse(Rule::response, std::str::from_utf8(input).ok()?).ok()?.next()?;
    let (consumed, mut version, mut code, mut reason, mut headers) = (resp.as_span().end(), 0u8, 0u16, &b""[..], Vec::new());
    for inner in resp.into_inner() {
        match inner.as_rule() {
            Rule::status_line => {
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::version => version = u8::from(p.as_str() == "1"),
                        Rule::status_code => code = p.as_str().parse::<u16>().ok()?,
                        Rule::reason_phrase => reason = p.as_str().as_bytes(),
                        _ => {}
                    }
                }
            }
            Rule::header => {
                let (mut name, mut val) = (&b""[..], &b""[..]);
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::header_name => name = p.as_str().as_bytes(),
                        Rule::header_value => val = trim_trailing_ows(p.as_str().as_bytes()),
                        _ => {}
                    }
                }
                headers.push((name, val));
            }
            _ => {}
        }
    }
    let header_count = headers.len();
    Some((ParsedResponse { version, code, reason, header_count, consumed }, headers))
}
#[inline]
pub fn bench_pest(input: &[u8]) -> usize {
    score_req(parse_pest(input))
}
fn parse_pest_uri_fields(input: &[u8]) -> Option<ParsedUri<'_>> {
    let text = std::str::from_utf8(input).ok()?;
    let top = Http1PestParser::parse(Rule::uri_ref, text).ok()?.next()?;
    let (mut scheme, mut host, mut port, mut path, mut query) = (None, None, None, None, None);
    for inner in top.into_inner() {
        match inner.as_rule() {
            Rule::scheme => scheme = Some(inner.as_str().as_bytes()),
            Rule::authority => {
                for ap in inner.into_inner() {
                    match ap.as_rule() {
                        Rule::ipv6_host => {
                            let b = ap.as_str().as_bytes();
                            host = Some(&b[1..b.len() - 1]);
                        }
                        Rule::reg_host => host = Some(ap.as_str().as_bytes()),
                        Rule::port => port = Some(ap.as_str().parse::<u16>().ok()?),
                        _ => {}
                    }
                }
            }
            Rule::uri_path => {
                if input.first() == Some(&b'/') && scheme.is_none() {
                    path = Some(&input[..inner.as_span().end()]);
                } else {
                    path = non_empty_slice(inner.as_str().as_bytes());
                }
            }
            Rule::uri_query => query = Some(inner.as_str().as_bytes()),
            _ => {}
        }
    }
    Some(ParsedUri { scheme, host, port, path, query })
}
#[inline]
pub fn parse_pest_uri(input: &[u8]) -> usize {
    parse_pest_uri_fields(input).map_or(0, |u| {
        let _ = black_box(u);
        input.len()
    })
}
fn parse_pest_range_specs(input: &[u8]) -> Option<Vec<ParsedRangeSpec>> {
    let h = Http1PestParser::parse(Rule::range_header, std::str::from_utf8(input).ok()?).ok()?.next()?;
    let mut specs = Vec::new();
    for sp in h.into_inner().filter(|i| i.as_rule() == Rule::range_spec) {
        let sfx = sp.as_str().starts_with('-');
        let mut ns = sp.into_inner().filter(|i| i.as_rule() == Rule::digits).map(|d| d.as_str().parse::<u64>().ok());
        if sfx {
            specs.push((None, Some(ns.next()??)));
        } else {
            let start = Some(ns.next()??);
            let end = match ns.next() {
                Some(Some(v)) => Some(v),
                Some(None) => return None,
                None => None,
            };
            specs.push((start, end));
        }
    }
    Some(specs)
}
#[inline]
pub fn parse_pest_range(input: &[u8]) -> usize {
    parse_pest_range_specs(input).map_or(0, |specs| {
        let len = specs.len();
        let _ = black_box(specs);
        len
    })
}
macro_rules! cf1 {
    ($p:expr) => {
        any().filter(|&b: &u8| ($p)(b)).repeated().at_least(1).to_slice()
    };
}
macro_rules! cf0 {
    ($p:expr) => {
        any().filter(|&b: &u8| ($p)(b)).repeated().to_slice()
    };
}
fn chumsky_http1_req_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>> {
    let (method, target, version) = (cf1!(is_tchar), cf1!(is_target), just(b" HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8)))));
    let hdr = cf1!(is_tchar).then_ignore(just(b':')).then_ignore(any().filter(|&b: &u8| is_ows(b)).repeated()).then(cf0!(is_not_crlf)).then_ignore(just(b"\r\n")).map(|p| {
        let _ = black_box(p);
    });
    just(b"\r\n").repeated().ignore_then(method).then_ignore(just(b' ')).then(target).then(version).then_ignore(just(b"\r\n")).then(hdr.repeated().count()).then_ignore(just(b"\r\n")).map_with(
        |(((method, target), version), header_count), ex| {
            let span: SimpleSpan = ex.span();
            ParsedRequest { method, target, version, header_count, consumed: span.end }
        },
    )
}
fn chumsky_http1_req_headers_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedRequestWithHeaders<'a>, extra::Err<EmptyErr>> {
    let (method, target, version) = (cf1!(is_tchar), cf1!(is_target), just(b" HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8)))));
    let hdr = cf1!(is_tchar).then_ignore(just(b':')).then_ignore(any().filter(|&b: &u8| is_ows(b)).repeated()).then(cf0!(is_not_crlf)).then_ignore(just(b"\r\n")).map(|(n, v)| (n, trim_trailing_ows(v)));
    just(b"\r\n").repeated().ignore_then(method).then_ignore(just(b' ')).then(target).then(version).then_ignore(just(b"\r\n")).then(hdr.repeated().collect::<Vec<_>>()).then_ignore(just(b"\r\n")).map_with(
        |(((method, target), version), headers), ex| {
            let span: SimpleSpan = ex.span();
            let header_count = headers.len();
            (ParsedRequest { method, target, version, header_count, consumed: span.end }, headers)
        },
    )
}
fn chumsky_http1_resp_headers_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedResponseWithHeaders<'a>, extra::Err<EmptyErr>> {
    let version = just(b"HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8))));
    let code = any().filter(|&b: &u8| b.is_ascii_digit()).repeated().exactly(3).to_slice().try_map(|b, _| parse_u16_bytes(b).ok_or_else(EmptyErr::default));
    let reason = just(b' ').ignore_then(cf0!(is_not_crlf)).or_not().map(|r| r.unwrap_or(&b""[..]));
    let hdr = cf1!(is_tchar).then_ignore(just(b':')).then_ignore(any().filter(|&b: &u8| is_ows(b)).repeated()).then(cf0!(is_not_crlf)).then_ignore(just(b"\r\n")).map(|(n, v)| (n, trim_trailing_ows(v)));
    just(b"\r\n").repeated().ignore_then(version).then_ignore(just(b' ')).then(code).then(reason).then_ignore(just(b"\r\n")).then(hdr.repeated().collect::<Vec<_>>()).then_ignore(just(b"\r\n")).map_with(
        |(((version, code), reason), headers), ex| {
            let span: SimpleSpan = ex.span();
            let header_count = headers.len();
            (ParsedResponse { version, code, reason, header_count, consumed: span.end }, headers)
        },
    )
}
pub fn chumsky_http1_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    chumsky_http1_req_parser().map(|r| score_req(Some(r)))
}
#[cfg(test)]
#[inline]
fn parse_chumsky_with<'a, P: Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> Option<ParsedRequest<'a>> {
    p.parse(input).into_output()
}
pub fn verify_combinator_request_parity(head: &[u8], expected: ParsedRequest<'_>, expected_headers: &[(&[u8], &[u8])]) -> Result<(), String> {
    let cp_req = chumsky_http1_req_headers_parser();
    let expected_pair = (expected, expected_headers.to_vec());
    let nom_res = nom_impl::parse_nom_with_headers(head);
    if nom_res.as_ref() != Some(&expected_pair) {
        return Err(format!("nom request parity mismatch: got {nom_res:?}, expected {expected_pair:?}"));
    }
    let winnow_res = winnow_impl::parse_winnow_with_headers(head);
    if winnow_res.as_ref() != Some(&expected_pair) {
        return Err(format!("winnow request parity mismatch: got {winnow_res:?}, expected {expected_pair:?}"));
    }
    let chumsky_res = cp_req.parse(head).into_output();
    if chumsky_res.as_ref() != Some(&expected_pair) {
        return Err(format!("chumsky request parity mismatch: got {chumsky_res:?}, expected {expected_pair:?}"));
    }
    if std::str::from_utf8(head).is_ok() {
        let pest_res = parse_pest_with_headers(head);
        if pest_res.as_ref() != Some(&expected_pair) {
            return Err(format!("pest request parity mismatch: got {pest_res:?}, expected {expected_pair:?}"));
        }
    }
    Ok(())
}
pub fn verify_combinator_response_parity(head: &[u8], expected: ParsedResponse<'_>, expected_headers: &[(&[u8], &[u8])]) -> Result<(), String> {
    let cp_resp = chumsky_http1_resp_headers_parser();
    let expected_pair = (expected, expected_headers.to_vec());
    let nom_res = nom_impl::parse_nom_response_with_headers(head);
    if nom_res.as_ref() != Some(&expected_pair) {
        return Err(format!("nom response parity mismatch: got {nom_res:?}, expected {expected_pair:?}"));
    }
    let winnow_res = winnow_impl::parse_winnow_response_with_headers(head);
    if winnow_res.as_ref() != Some(&expected_pair) {
        return Err(format!("winnow response parity mismatch: got {winnow_res:?}, expected {expected_pair:?}"));
    }
    let chumsky_res = cp_resp.parse(head).into_output();
    if chumsky_res.as_ref() != Some(&expected_pair) {
        return Err(format!("chumsky response parity mismatch: got {chumsky_res:?}, expected {expected_pair:?}"));
    }
    if std::str::from_utf8(head).is_ok() {
        let pest_res = parse_pest_response_with_headers(head);
        if pest_res.as_ref() != Some(&expected_pair) {
            return Err(format!("pest response parity mismatch: got {pest_res:?}, expected {expected_pair:?}"));
        }
    }
    Ok(())
}
pub fn verify_combinator_uri_parity(input: &[u8], expected: ParsedUri<'_>) -> Result<(), String> {
    let cu = chumsky_uri_fields_parser();
    let nom_res = nom_impl::parse_nom_uri_fields(input);
    if nom_res != Some(expected) {
        return Err(format!("nom uri parity mismatch: got {nom_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
    }
    let winnow_res = winnow_impl::parse_winnow_uri_fields(input);
    if winnow_res != Some(expected) {
        return Err(format!("winnow uri parity mismatch: got {winnow_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
    }
    let chumsky_res = cu.parse(input).into_output();
    if chumsky_res != Some(expected) {
        return Err(format!("chumsky uri parity mismatch: got {chumsky_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
    }
    if std::str::from_utf8(input).is_ok() {
        let pest_res = parse_pest_uri_fields(input);
        if pest_res != Some(expected) {
            return Err(format!("pest uri parity mismatch: got {pest_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
        }
    }
    Ok(())
}
pub fn verify_combinator_range_parity(input: &[u8], expected_specs: &[marbhttp_header::range::ByteRangeSpec]) -> Result<(), String> {
    use marbhttp_header::range::ByteRangeSpec;
    let expected: Vec<ParsedRangeSpec> = expected_specs
        .iter()
        .map(|s| match *s {
            ByteRangeSpec::FromTo(a, b) => (Some(a), Some(b)),
            ByteRangeSpec::From(a) => (Some(a), None),
            ByteRangeSpec::Suffix(n) => (None, Some(n)),
        })
        .collect();
    let cr = chumsky_range_specs_parser();
    let nom_res = nom_impl::parse_nom_range_specs(input);
    if nom_res.as_deref() != Some(expected.as_slice()) {
        return Err(format!("nom range parity mismatch: got {nom_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
    }
    let winnow_res = winnow_impl::parse_winnow_range_specs(input);
    if winnow_res.as_deref() != Some(expected.as_slice()) {
        return Err(format!("winnow range parity mismatch: got {winnow_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
    }
    let chumsky_res = cr.parse(input).into_output();
    if chumsky_res.as_deref() != Some(expected.as_slice()) {
        return Err(format!("chumsky range parity mismatch: got {chumsky_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
    }
    if std::str::from_utf8(input).is_ok() {
        let pest_res = parse_pest_range_specs(input);
        if pest_res.as_deref() != Some(expected.as_slice()) {
            return Err(format!("pest range parity mismatch: got {pest_res:?}, expected {expected:?} for {:?}", String::from_utf8_lossy(input)));
        }
    }
    Ok(())
}
#[inline]
pub fn parse_chumsky_usize_with<'a, P: Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> usize {
    p.parse(input).into_output().unwrap_or(0)
}
fn chumsky_uri_fields_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedUri<'a>, extra::Err<EmptyErr>> {
    let userinfo = cf1!(is_userinfo).then_ignore(just(b'@'));
    let ipv6 = just(b'[').ignore_then(cf1!(is_ipv6)).then_ignore(just(b']'));
    let reg_host = cf1!(is_reg_host);
    let port = just(b':').ignore_then(cf1!(|b: u8| b.is_ascii_digit())).try_map(|b, _| parse_u16_bytes(b).ok_or_else(EmptyErr::default));
    let authority = userinfo.or_not().ignore_then(ipv6.or(reg_host)).then(port.or_not());
    let (scheme, path, query) = (cf1!(is_scheme), cf0!(is_path), just(b'?').ignore_then(cf0!(is_query)));
    let abs =
        scheme.then_ignore(just(b"://")).then(authority).then(path).then(query.or_not()).map(|(((sc, (host, port)), p), q)| ParsedUri { scheme: Some(sc), host: Some(host), port, path: non_empty_slice(p), query: q });
    let origin = just(b'/').then(path).to_slice().then(query.or_not()).map(|(p, q)| ParsedUri { scheme: None, host: None, port: None, path: Some(p), query: q });
    let asterisk = just(b"*").to(ParsedUri { scheme: None, host: None, port: None, path: None, query: None });
    let auth_only = authority.map(|(host, port)| ParsedUri { scheme: None, host: Some(host), port, path: None, query: None });
    abs.or(origin).or(asterisk).or(auth_only).then_ignore(end())
}
pub fn chumsky_uri_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    chumsky_uri_fields_parser().map_with(|u, ex| {
        let _ = black_box(u);
        let span: SimpleSpan = ex.span();
        span.end - span.start
    })
}
fn chumsky_range_specs_parser<'a>() -> impl Parser<'a, &'a [u8], Vec<ParsedRangeSpec>, extra::Err<EmptyErr>> {
    let digits = cf1!(|b: u8| b.is_ascii_digit()).try_map(|b, _| parse_u64_opt(Some(b)).ok_or_else(EmptyErr::default));
    let ows = any().filter(|&b: &u8| is_ows(b)).repeated();
    let spec = digits.then_ignore(just(b'-')).then(digits.or_not()).map(|(s, e)| (Some(s), e)).or(just(b'-').ignore_then(digits).map(|e| (None, Some(e))));
    just(b"bytes=").ignore_then(spec.separated_by(ows.then_ignore(just(b',')).then_ignore(ows)).at_least(1).collect::<Vec<_>>()).then_ignore(ows).then_ignore(end())
}
pub fn chumsky_range_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    chumsky_range_specs_parser().map(|specs| {
        let len = specs.len();
        let _ = black_box(specs);
        len
    })
}

#[cfg(test)]
mod tests {
    use super::{nom_impl::parse_nom, winnow_impl::parse_winnow, *};
    use crate::build_http_request_payloads;

    #[test]
    fn all_parser_combinators_match_marbhttp_on_all_benchmark_payloads() {
        let (payloads, cp_req, cp) = (build_http_request_payloads("med", true), chumsky_http1_req_parser(), chumsky_http1_parser());
        for (label, buf) in &payloads {
            let mut r = marbhttp_header::span::Request::default();
            let consumed = marbhttp_header::span::parse_request(buf, &mut r).unwrap_or_else(|e| panic!("marbhttp failed on {label}: {e:?}"));
            let (exp, score) = (ParsedRequest { method: r.method_slice(buf), target: r.path_slice(buf), version: r.version, header_count: r.count, consumed }, consumed + r.count);
            let exp_hdrs: Vec<(&[u8], &[u8])> = r.headers_slice().iter().map(|h| (h.name.as_slice(buf), trim_trailing_ows(h.value.as_slice(buf)))).collect();
            verify_combinator_request_parity(&buf[..consumed], exp, &exp_hdrs).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!((parse_nom(buf), parse_winnow(buf), parse_pest(buf), parse_chumsky_with(&cp_req, buf)), (Some(exp), Some(exp), Some(exp), Some(exp)), "{label}");
            assert_eq!((bench_nom(buf), bench_winnow(buf), bench_pest(buf), parse_chumsky_usize_with(&cp, buf)), (score, score, score, score), "{label}");
        }
    }
    #[test]
    fn all_parser_combinators_reject_malformed_requests() {
        let cp_req = chumsky_http1_req_parser();
        for &bad in &[
            &b""[..],
            b"GET / HTTP/1.1\r\nHost: example.com\r\n",
            b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
            b"G T / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nBad Header: val\r\n\r\n",
            b"GET / HTTP/1.1\r\nMissingColon\r\n\r\n",
        ] {
            assert_eq!((parse_nom(bad), parse_winnow(bad), parse_pest(bad), parse_chumsky_with(&cp_req, bad)), (None, None, None, None), "{:?}", String::from_utf8_lossy(bad));
        }
    }
    #[test]
    fn all_parser_combinators_accept_rfc9112_leading_crlf_and_responses() {
        let req_buf = b"\r\n\r\nGET /lead HTTP/1.1\r\nHost: example.com\r\nX-A: 1 \r\n\r\n";
        let mut r = marbhttp_header::span::Request::default();
        let consumed = marbhttp_header::span::parse_request(req_buf, &mut r).unwrap();
        let exp = ParsedRequest { method: r.method_slice(req_buf), target: r.path_slice(req_buf), version: r.version, header_count: r.count, consumed };
        let exp_hdrs: Vec<(&[u8], &[u8])> = r.headers_slice().iter().map(|h| (h.name.as_slice(req_buf), trim_trailing_ows(h.value.as_slice(req_buf)))).collect();
        verify_combinator_request_parity(&req_buf[..consumed], exp, &exp_hdrs).unwrap();

        for resp_buf in [&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Tag: ok \r\n\r\n"[..], b"\r\nHTTP/1.0 204 \r\nX-Empty: 1\r\n\r\n", b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n"] {
            let mut resp = marbhttp_header::span::Response::default();
            let rc = marbhttp_header::span::parse_response(resp_buf, &mut resp).unwrap();
            let rexp = ParsedResponse { version: resp.version, code: resp.code, reason: resp.reason.as_slice(resp_buf), header_count: resp.count, consumed: rc };
            let rhdrs: Vec<(&[u8], &[u8])> = resp.headers_slice().iter().map(|h| (h.name.as_slice(resp_buf), trim_trailing_ows(h.value.as_slice(resp_buf)))).collect();
            verify_combinator_response_parity(&resp_buf[..rc], rexp, &rhdrs).unwrap();
        }
    }
    #[test]
    fn all_parser_combinators_match_marbhttp_on_uri_cases() {
        let cu = chumsky_uri_parser();
        for &uri in &[&b"/v1/items/42?sort=desc&limit=50"[..], b"https://api.example.com:8443/v1/items?a=1&b=2", b"http://[2001:db8::1]:8080/health?check=full", b"cdn.example.com:443", b"*"] {
            let t = marbhttp_header::uri::parse_target_bytes(uri).unwrap();
            let exp = ParsedUri {
                scheme: t.scheme_slice(uri),
                host: t.authority().map(|a| a.host_unbracketed(uri)),
                port: t.authority().and_then(|a| a.port()),
                path: t.path_slice(uri).and_then(non_empty_slice),
                query: t.query_slice(uri),
            };
            verify_combinator_uri_parity(uri, exp).unwrap();
            assert_eq!((parse_nom_uri(uri), parse_winnow_uri(uri), parse_pest_uri(uri), parse_chumsky_usize_with(&cu, uri)), (uri.len(), uri.len(), uri.len(), uri.len()));
        }
    }
    #[test]
    fn all_parser_combinators_match_marbhttp_on_range_header() {
        let (cr, val, mut specs) = (chumsky_range_parser(), b"bytes=0-499, 500-999, 1000-1499, -200, 1500-", [marbhttp_header::range::ByteRangeSpec::From(0); 8]);
        let n = marbhttp_header::range::parse_byte_ranges_into(val, &mut specs).unwrap();
        verify_combinator_range_parity(val, &specs[..n]).unwrap();
        assert_eq!((n, parse_nom_range(val), parse_winnow_range(val), parse_pest_range(val), parse_chumsky_usize_with(&cr, val)), (5, 5, 5, 5, 5));
    }
}
