//! Macros for [`bombyx-contract`](https://crates.io/crates/bombyx-contract). Use them through `bombyx_contract::prelude`.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as Tokens};
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{
    Attribute, Error, Expr, Fields, FnArg, Ident, Item, ItemEnum, ItemFn, ItemMod, ItemStruct, LitByte, LitInt, LitStr,
    Pat, Result, Token, Type, parse_macro_input,
};

fn krate() -> Tokens {
    quote!(::bombyx_contract)
}

fn named_fields(s: &ItemStruct) -> Result<Vec<(Ident, Type)>> {
    match &s.fields {
        Fields::Named(f) => Ok(f.named.iter().map(|f| (f.ident.clone().unwrap(), f.ty.clone())).collect()),
        Fields::Unit => Ok(Vec::new()),
        Fields::Unnamed(_) => Err(Error::new(s.span(), "expected named fields")),
    }
}

fn no_generics(s: &ItemStruct) -> Result<()> {
    if s.generics.params.is_empty() {
        Ok(())
    } else {
        Err(Error::new(s.generics.span(), "generic parameters are not supported"))
    }
}

fn is_id(ty: &Type) -> bool {
    matches!(ty, Type::Path(p) if p.qself.is_none() && p.path.segments.last().is_some_and(|s| s.ident == "Id" && s.arguments.is_empty()))
}

fn idl_ty(ty: &Type) -> Tokens {
    let k = krate();
    if is_id(ty) { quote!(#k::idl::Ty::Id) } else { quote!(<#ty as #k::Field>::TY) }
}

fn snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn has_attr(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().any(|a| a.path().segments.last().is_some_and(|s| s.ident == name))
}

fn find_attr<'a>(attrs: &'a [Attribute], name: &str) -> Option<&'a Attribute> {
    attrs.iter().find(|a| a.path().segments.last().is_some_and(|s| s.ident == name))
}

/// Account data with a fixed layout: an optional type byte, then each field in declaration order (little-endian).
///
/// `#[state(tag = b'A')]` checks the type byte on load and writes it on save. `#[state(tag = b'V', trailing)]` allows
/// extra bytes after the state.
#[proc_macro_attribute]
pub fn state(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStruct);
    let args = parse_macro_input!(attr as StateArgs);
    expand_state(args, item).unwrap_or_else(Error::into_compile_error).into()
}

#[derive(Default)]
struct StateArgs {
    tag: Option<LitByte>,
    trailing: bool,
}

impl Parse for StateArgs {
    fn parse(input: ParseStream) -> Result<Self> {
        let mut a = StateArgs::default();
        while !input.is_empty() {
            let k: Ident = input.parse()?;
            if k == "tag" {
                input.parse::<Token![=]>()?;
                a.tag = Some(input.parse()?);
            } else if k == "trailing" {
                a.trailing = true;
            } else {
                return Err(Error::new(k.span(), "expected `tag = b'X'` or `trailing`"));
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(a)
    }
}

fn field_checks(fields: &[(Ident, Type)]) -> Vec<Tokens> {
    let k = krate();
    let mut off = quote!(0);
    let mut checks = Vec::new();
    for (_, ty) in fields {
        checks.push(quote!(<#ty as #k::Field>::check(p.add(#off))?;));
        off = quote!(#off + ::core::mem::size_of::<#ty>());
    }
    checks
}

fn expand_state(args: StateArgs, item: ItemStruct) -> Result<Tokens> {
    no_generics(&item)?;
    let k = krate();
    let name = &item.ident;
    let fields = named_fields(&item)?;
    let checks = field_checks(&fields);
    let mut specs = Vec::new();
    for (f, ty) in &fields {
        let n = f.to_string();
        let t = idl_ty(ty);
        specs.push(quote!(#k::idl::Field { name: #n, ty: #t }));
    }
    let label = name.to_string();
    let tag = match &args.tag {
        Some(t) => quote!(::core::option::Option::Some(#t)),
        None => quote!(::core::option::Option::None),
    };
    let trailing = args.trailing;
    Ok(quote! {
        #[repr(C, packed)]
        #[derive(Clone, Copy)]
        #[cfg_attr(not(target_arch = "wasm32"), derive(Debug, PartialEq, Eq))]
        #item

        // SAFETY: a packed struct of `Field`s; `check` checks each of them.
        unsafe impl #k::State for #name {
            const TAG: ::core::option::Option<u8> = #tag;
            const TRAILING: bool = #trailing;
            const SPEC: #k::idl::StateSpec = #k::idl::StateSpec {
                name: #label,
                tag: #tag,
                trailing: #trailing,
                fields: &[ #( #specs ),* ],
            };

            #[allow(unused_variables)]
            unsafe fn check(p: *const u8) -> #k::Result {
                // SAFETY: each offset is within size_of::<Self>(), guaranteed by the caller.
                unsafe { #( #checks )* }
                ::core::result::Result::Ok(())
            }
        }
    })
}

/// An event. The topic is the struct name in snake_case without an `Event` suffix (`TransferEvent` → `transfer`),
/// at most 8 bytes; `#[event(name = "...")]` sets it. Declare events inside the `#[program]` module so they are in the IDL.
#[proc_macro_attribute]
pub fn event(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStruct);
    let name = parse_macro_input!(attr as EventArgs);
    expand_event(name, item).unwrap_or_else(Error::into_compile_error).into()
}

#[derive(Default)]
struct EventArgs {
    name: Option<LitStr>,
}

impl Parse for EventArgs {
    fn parse(input: ParseStream) -> Result<Self> {
        if input.is_empty() {
            return Ok(Self::default());
        }
        let k: Ident = input.parse()?;
        if k != "name" {
            return Err(Error::new(k.span(), "expected `name = \"...\"`"));
        }
        input.parse::<Token![=]>()?;
        Ok(Self { name: Some(input.parse()?) })
    }
}

fn event_name(item: &ItemStruct, args: &EventArgs) -> String {
    match &args.name {
        Some(n) => n.value(),
        None => {
            let s = item.ident.to_string();
            snake(s.strip_suffix("Event").filter(|r| !r.is_empty()).unwrap_or(&s))
        }
    }
}

fn expand_event(args: EventArgs, item: ItemStruct) -> Result<Tokens> {
    no_generics(&item)?;
    let k = krate();
    let name = &item.ident;
    let topic = event_name(&item, &args);
    let fields = named_fields(&item)?;
    let field_checks = field_checks(&fields);
    let checks = fields.into_iter().map(|(_, ty)| {
        quote! {
            const _: () = ::core::assert!(
                !::core::matches!(<#ty as #k::Field>::TY, #k::idl::Ty::Bytes(_)),
                "event fields must be fixed-size"
            );
        }
    });
    Ok(quote! {
        #[repr(C, packed)]
        #[derive(Clone, Copy)]
        #[cfg_attr(not(target_arch = "wasm32"), derive(Debug, PartialEq, Eq))]
        #item

        #( #checks )*

        impl #k::Event for #name {
            const TOPIC: [u8; #k::idl::TOPIC_LEN] = #k::idl::topic(#topic);

            #[allow(unused_variables)]
            unsafe fn check(p: *const u8) -> #k::Result {
                // SAFETY: each offset is within size_of::<Self>(), guaranteed by the caller.
                unsafe { #( #field_checks )* }
                ::core::result::Result::Ok(())
            }
        }
    })
}

/// Program error codes: variant `n` (its discriminant) is `Error::custom(n)`. In the IDL the name is SCREAMING_SNAKE_CASE.
/// Declare it inside the `#[program]` module so it is in the IDL.
#[proc_macro_attribute]
pub fn error_code(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemEnum);
    if !attr.is_empty() {
        return Error::new(Span::call_site(), "#[error_code] takes no arguments").into_compile_error().into();
    }
    let k = krate();
    let name = &item.ident;
    let checks = item.variants.iter().map(|v| {
        let vn = &v.ident;
        quote! {
            const _: () = assert!(
                (#name::#vn as isize) >= 0 && (#name::#vn as isize) <= (u16::MAX as isize),
                "#[error_code] discriminants must be in 0..=65535"
            );
        }
    });
    quote! {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #item

        #( #checks )*

        impl ::core::convert::From<#name> for #k::Error {
            fn from(e: #name) -> Self {
                #k::Error::custom(e as u16)
            }
        }
    }
    .into()
}

/// The accounts of an instruction, in order. Field types: `Account<T>` (owned by this program, holding `T`),
/// `MaybeAccount<T>` (optional typed account), `Uninit<T>` (created manually by the handler),
/// `Signer` (enforces signer), `Program` (enforces executable), `Acc` (no checks).
///
/// Struct-level `#[instruction(arg1: T1, ...)]` brings instruction arguments into scope for `seeds`, `space`,
/// `realloc`, `owner`, `address`, `constraint`, and `close_withdraw`. Structs using `#[instruction(...)]`,
/// `close`, or `close_withdraw` must be declared inside the `#[program]` module.
///
/// `#[account(...)]`: `mut`, `signer`, `executable`, `init`, `init_if_needed`, `space = expr`, `realloc = expr`,
/// `close = field`, `close_withdraw = expr`, `signed_by = field [@ err]`, `has_one = other [@ err]`,
/// `owner = expr [@ err]`, `address = expr [@ err]`, `seeds = [e1, ...] [@ err]`, `seeds_program = expr`,
/// `constraint = expr [@ err]`.
#[proc_macro_derive(Accounts, attributes(account, instruction))]
pub fn derive_accounts(item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemStruct);
    expand_accounts(item).unwrap_or_else(Error::into_compile_error).into()
}

struct IxArg {
    ident: Ident,
    ty: Type,
}

impl Parse for IxArg {
    fn parse(input: ParseStream) -> Result<Self> {
        let ident: Ident = input.parse()?;
        input.parse::<Token![:]>()?;
        let ty: Type = input.parse()?;
        Ok(Self { ident, ty })
    }
}

fn parse_instruction_args(attrs: &[Attribute]) -> Result<Vec<IxArg>> {
    let mut out = Vec::new();
    for a in attrs.iter().filter(|a| a.path().is_ident("instruction")) {
        let list = a.parse_args_with(Punctuated::<IxArg, Token![,]>::parse_terminated)?;
        out.extend(list);
    }
    Ok(out)
}

enum Rule {
    Mut,
    Signer,
    Init,
    InitIfNeeded,
    Space(Expr),
    Realloc(Expr),
    Close(Ident),
    CloseWithdraw(Expr),
    Executable(Option<Expr>),
    SignedBy(Ident, Option<Expr>),
    HasOne(Ident, Option<Expr>),
    Owner(Expr, Option<Expr>),
    Seeds(Vec<Expr>, Option<Expr>),
    SeedsProgram(Expr),
    Address(Expr, Option<Expr>),
    Constraint(Expr, Option<Expr>),
}

impl Parse for Rule {
    fn parse(input: ParseStream) -> Result<Self> {
        if input.peek(Token![mut]) {
            input.parse::<Token![mut]>()?;
            return Ok(Rule::Mut);
        }
        let k: Ident = input.parse()?;
        let err = |input: ParseStream| -> Result<Option<Expr>> {
            if input.peek(Token![@]) {
                input.parse::<Token![@]>()?;
                Ok(Some(input.parse()?))
            } else {
                Ok(None)
            }
        };
        match k.to_string().as_str() {
            "signer" => Ok(Rule::Signer),
            "init" => Ok(Rule::Init),
            "init_if_needed" => Ok(Rule::InitIfNeeded),
            "space" => {
                input.parse::<Token![=]>()?;
                Ok(Rule::Space(input.parse()?))
            }
            "realloc" => {
                input.parse::<Token![=]>()?;
                Ok(Rule::Realloc(input.parse()?))
            }
            "close" => {
                input.parse::<Token![=]>()?;
                Ok(Rule::Close(input.parse()?))
            }
            "close_withdraw" => {
                input.parse::<Token![=]>()?;
                Ok(Rule::CloseWithdraw(input.parse()?))
            }
            "executable" => Ok(Rule::Executable(err(input)?)),
            "signed_by" => {
                input.parse::<Token![=]>()?;
                let field = input.parse()?;
                Ok(Rule::SignedBy(field, err(input)?))
            }
            "has_one" => {
                input.parse::<Token![=]>()?;
                let other = input.parse()?;
                Ok(Rule::HasOne(other, err(input)?))
            }
            "owner" => {
                input.parse::<Token![=]>()?;
                let e = input.parse()?;
                Ok(Rule::Owner(e, err(input)?))
            }
            "seeds" => {
                input.parse::<Token![=]>()?;
                let content;
                syn::bracketed!(content in input);
                let list = Punctuated::<Expr, Token![,]>::parse_terminated(&content)?;
                Ok(Rule::Seeds(list.into_iter().collect(), err(input)?))
            }
            "seeds_program" => {
                input.parse::<Token![=]>()?;
                Ok(Rule::SeedsProgram(input.parse()?))
            }
            "address" => {
                input.parse::<Token![=]>()?;
                let e = input.parse()?;
                Ok(Rule::Address(e, err(input)?))
            }
            "constraint" => {
                input.parse::<Token![=]>()?;
                let e = input.parse()?;
                Ok(Rule::Constraint(e, err(input)?))
            }
            _ => Err(Error::new(
                k.span(),
                "expected `mut`, `signer`, `init`, `init_if_needed`, `space`, `realloc`, `close`, `close_withdraw`, `executable`, `signed_by`, `has_one`, `owner`, `seeds`, `seeds_program`, `address` or `constraint`",
            )),
        }
    }
}

fn is_signer_ty(ty: &Type) -> bool {
    matches!(ty, Type::Path(p) if p.qself.is_none() && p.path.segments.last().is_some_and(|s| s.ident == "Signer" && s.arguments.is_empty()))
}

fn expand_accounts(item: ItemStruct) -> Result<Tokens> {
    no_generics(&item)?;
    let k = krate();
    let name = &item.ident;
    let ix_args = parse_instruction_args(&item.attrs)?;
    let Fields::Named(fields) = &item.fields else {
        return Err(Error::new(item.span(), "expected named fields"));
    };
    let mut specs = Vec::new();
    let mut bits = Vec::new();
    let mut normal_loads = Vec::new();
    let mut normal_bindings = Vec::new();
    let mut init_loads = Vec::new();
    let mut checks = Vec::new();
    let mut reallocs = Vec::new();
    let mut closes = Vec::new();
    let mut names = Vec::new();
    let mut states = Vec::new();
    for (i, f) in fields.named.iter().enumerate() {
        let id = f.ident.clone().unwrap();
        let ty = &f.ty;
        let mut rules = Vec::new();
        for a in f.attrs.iter().filter(|a| a.path().is_ident("account")) {
            rules.extend(a.parse_args_with(Punctuated::<Rule, Token![,]>::parse_terminated)?);
        }
        let is_init = rules.iter().any(|r| matches!(r, Rule::Init));
        let is_init_if_needed = rules.iter().any(|r| matches!(r, Rule::InitIfNeeded));
        if is_init && is_init_if_needed {
            return Err(Error::new(f.span(), "cannot combine `init` and `init_if_needed`"));
        }
        let has_close = rules.iter().any(|r| matches!(r, Rule::Close(_) | Rule::CloseWithdraw(_)));
        let has_realloc = rules.iter().any(|r| matches!(r, Rule::Realloc(_)));
        let writable = rules.iter().any(|r| matches!(r, Rule::Mut)) || is_init || is_init_if_needed || has_close || has_realloc;
        let signer = rules.iter().any(|r| matches!(r, Rule::Signer)) || is_signer_ty(ty);
        let ix = u8::try_from(i).map_err(|_| Error::new(f.span(), "too many accounts"))?;
        let label = id.to_string();
        let w = quote!(#writable || <#ty as #k::FromAcc>::WRITABLE);
        specs.push(quote!(#k::idl::AccountSpec { name: #label, writable: #w, signer: #signer }));
        states.push(quote!(<#ty as #k::FromAcc>::STATE));
        bits.push(quote!((#w) as u8 | ((#signer as u8) << 1)));

        let space_expr = rules.iter().find_map(|r| match r {
            Rule::Space(e) => Some(quote!(::core::option::Option::Some(#e))),
            _ => None,
        });
        let init_seeds = rules.iter().find_map(|r| match r {
            Rule::Seeds(list, _) => Some(list.clone()),
            _ => None,
        });
        if is_init || is_init_if_needed {
            if rules.iter().any(|r| matches!(r, Rule::SeedsProgram(_))) {
                return Err(Error::new(f.span(), "`seeds_program` cannot be combined with `init` or `init_if_needed`"));
            }
            let Some(seed_list) = init_seeds else {
                return Err(Error::new(f.span(), "`init` / `init_if_needed` requires `seeds = [...]`"));
            };
            let space_tok = space_expr.unwrap_or_else(|| quote!(::core::option::Option::None));
            if is_init {
                init_loads.push(quote! {
                    <#ty>::init_into(
                        #k::Acc(#ix),
                        &[ #( ::core::convert::AsRef::<[u8]>::as_ref(&(#seed_list)) ),* ],
                        #space_tok,
                        &raw mut (*dst).#id,
                    )?;
                });
            } else {
                init_loads.push(quote! {
                    <#ty>::init_if_needed_into(
                        ctx,
                        #k::Acc(#ix),
                        &[ #( ::core::convert::AsRef::<[u8]>::as_ref(&(#seed_list)) ),* ],
                        #space_tok,
                        &raw mut (*dst).#id,
                    )?;
                });
            }
        } else {
            normal_loads.push(quote!(<#ty as #k::FromAcc>::load_into(ctx, #k::Acc(#ix), &raw mut (*dst).#id)?;));
            normal_bindings.push(quote!(let #id = &*(&raw const (*dst).#id);));
        }

        let wrong = quote!(#k::Error::WRONG_ACCOUNT);
        let seeds_prog = rules.iter().find_map(|r| match r {
            Rule::SeedsProgram(e) => Some(quote!(#e)),
            _ => None,
        });
        for r in rules {
            match r {
                Rule::Mut | Rule::Signer | Rule::Init | Rule::InitIfNeeded | Rule::Space(_) | Rule::SeedsProgram(_) => {}
                Rule::Realloc(e) => {
                    reallocs.push(quote!((&mut *(&raw mut (*dst).#id)).realloc(#e)?;));
                }
                Rule::Close(target) => {
                    closes.push(quote! {
                        let __close_target = #k::FromAcc::acc(&self.#target);
                        #k::require!(self.#id.id() != __close_target.id(), #k::Error::WRONG_ACCOUNT);
                        self.#id.close(__close_target)?;
                    });
                }
                Rule::CloseWithdraw(addr_expr) => {
                    closes.push(quote! {
                        let __close_addr: #k::Id = ::core::convert::Into::into(#addr_expr);
                        self.#id.close_withdraw(&__close_addr)?;
                    });
                }
                Rule::Executable(err) => {
                    let err = err.map_or(wrong.clone(), |e| quote!(#e));
                    checks.push(quote!(#k::require!(#k::FromAcc::acc(#id).is_program(), #err);));
                }
                Rule::SignedBy(field, err) => checks.push(match err {
                    Some(e) => quote!(#k::require!(ctx.is_signer(&#id.#field), #e);),
                    None => quote!(ctx.require_signer(&#id.#field)?;),
                }),
                Rule::HasOne(other, err) => {
                    let err = err.map_or(wrong.clone(), |e| quote!(#e));
                    checks.push(quote!(#k::require!(#id.#other == #k::FromAcc::acc(#other).id(), #err);));
                }
                Rule::Owner(e, err) => {
                    let err = err.map_or(wrong.clone(), |e| quote!(#e));
                    checks.push(quote!(#k::require!(#k::FromAcc::acc(#id).owner() == ::core::option::Option::Some(#e), #err);));
                }
                Rule::Seeds(list, err) => {
                    // `init` and `init_if_needed` already verify/create PDA from `seeds` in Phase B.
                    if is_init || is_init_if_needed {
                        continue;
                    }
                    let err = err.map_or(wrong.clone(), |e| quote!(#e));
                    let prog = seeds_prog.clone().unwrap_or_else(|| quote!(*ctx.program_id()));
                    checks.push(quote! {
                        {
                            let __pda_prog: #k::Id = #prog;
                            let __expected_pda = ctx.pda(&__pda_prog, &[ #( ::core::convert::AsRef::<[u8]>::as_ref(&(#list)) ),* ])?;
                            #k::require!(#k::FromAcc::acc(#id).id() == __expected_pda, #err);
                        }
                    });
                }
                Rule::Address(e, err) => {
                    let err = err.map_or(wrong.clone(), |e| quote!(#e));
                    checks.push(quote!(#k::require!(#k::FromAcc::acc(#id).id() == #e, #err);));
                }
                Rule::Constraint(e, err) => {
                    let err = err.map_or(wrong.clone(), |e| quote!(#e));
                    checks.push(quote!(#k::require!(#e, #err);));
                }
            }
        }
        names.push(id);
    }

    let load_body = if init_loads.is_empty() && reallocs.is_empty() {
        quote! {
            const REQ: &[u8] = &[ #( #bits ),* ];
            #k::idl::check_accounts(ctx, REQ)?;
            // SAFETY: the caller guarantees `dst`; every field is written before it is read.
            let Self { #( #names ),* } = unsafe {
                #( #normal_loads )*
                &*dst
            };
            #( #checks )*
            ::core::result::Result::Ok(())
        }
    } else {
        quote! {
            const REQ: &[u8] = &[ #( #bits ),* ];
            #k::idl::check_accounts(ctx, REQ)?;
            // SAFETY: the caller guarantees `dst`; non-init fields are loaded first so init seeds can reference them.
            unsafe {
                #( #normal_loads )*
                {
                    #( #normal_bindings )*
                    #( #init_loads )*
                }
                {
                    let Self { #( #names ),* } = &*dst;
                    #( #checks )*
                }
                #( #reallocs )*
            }
            ::core::result::Result::Ok(())
        }
    };

    let finalize_impl = if closes.is_empty() {
        quote!()
    } else {
        quote! {
            impl #k::FinalizeAccounts for #name {
                #[allow(unused_variables)]
                fn finalize(&mut self, ctx: &#k::Ctx) -> #k::Result {
                    #( #closes )*
                    ::core::result::Result::Ok(())
                }
            }
        }
    };

    if ix_args.is_empty() {
        Ok(quote! {
            impl #k::Accounts for #name {
                const SPECS: &'static [#k::idl::AccountSpec] = &[ #( #specs ),* ];
                const STATES: &'static [::core::option::Option<#k::idl::StateSpec>] = &[ #( #states ),* ];

                #[allow(unused_variables)]
                unsafe fn load_into(ctx: &#k::Ctx, dst: *mut Self) -> #k::Result {
                    #load_body
                }
            }

            #finalize_impl
        })
    } else {
        let arg_params = ix_args.iter().map(|a| {
            let id = &a.ident;
            let ty = &a.ty;
            quote!(#id: #ty)
        });
        Ok(quote! {
            impl #name {
                #[doc(hidden)]
                #[allow(unused_variables, clippy::too_many_arguments)]
                pub unsafe fn __bombyx_load_with_args(ctx: &#k::Ctx, dst: *mut Self, #( #arg_params ),*) -> #k::Result {
                    #load_body
                }
            }

            impl #k::Accounts for #name {
                const SPECS: &'static [#k::idl::AccountSpec] = &[ #( #specs ),* ];
                const STATES: &'static [::core::option::Option<#k::idl::StateSpec>] = &[ #( #states ),* ];

                #[allow(unused_variables)]
                unsafe fn load_into(_ctx: &#k::Ctx, _dst: *mut Self) -> #k::Result {
                    ::core::result::Result::Err(#k::Error::BAD_INSTRUCTION)
                }
            }

            #finalize_impl
        })
    }
}

/// The contract. Every `pub fn` in the module is an instruction, numbered from 0 in declaration order (`#[ix(n)]` sets
/// the number); other functions are private. A handler takes `ctx: &Ctx`, then `accounts: &mut SomeAccounts` if the
/// instruction has accounts, then its arguments, whose types are `u8 u16 u32 u64 bool Id [u8; N] Bytes<N>`. `#[event]` structs and `#[error_code]` enums declared in the
/// module go into the IDL.
#[proc_macro_attribute]
pub fn program(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemMod);
    if !attr.is_empty() {
        return Error::new(Span::call_site(), "#[program] takes no arguments").into_compile_error().into();
    }
    expand_program(item).unwrap_or_else(Error::into_compile_error).into()
}

struct Ix {
    tag: Tokens,
    name: Ident,
    accounts: Option<Type>,
    args: Vec<(Ident, Type)>,
}

fn accounts_type(arg: &FnArg) -> Option<Type> {
    let FnArg::Typed(p) = arg else { return None };
    match &*p.ty {
        Type::Reference(r) if r.mutability.is_some() => Some((*r.elem).clone()),
        _ => None,
    }
}

fn instruction(f: &mut ItemFn, index: usize) -> Result<Ix> {
    let mut tag = None;
    let mut keep = Vec::new();
    for a in f.attrs.drain(..) {
        if a.path().is_ident("ix") {
            tag = Some(a.parse_args::<LitInt>()?);
        } else {
            keep.push(a);
        }
    }
    f.attrs = keep;
    let tag = match tag {
        Some(t) => quote!(#t),
        None => {
            let n = u8::try_from(index).map_err(|_| Error::new(f.sig.ident.span(), "more than 256 instructions"))?;
            quote!(#n)
        }
    };
    let mut inputs = f.sig.inputs.iter().peekable();
    if !matches!(inputs.next(), Some(FnArg::Typed(p)) if matches!(&*p.ty, Type::Reference(r) if r.mutability.is_none()))
    {
        return Err(Error::new(f.sig.span(), "the first parameter must be `ctx: &Ctx`"));
    }
    let accounts = inputs.peek().and_then(|a| accounts_type(a));
    if accounts.is_some() {
        inputs.next();
    }
    let mut args = Vec::new();
    for a in inputs {
        let FnArg::Typed(p) = a else {
            return Err(Error::new(a.span(), "unexpected receiver"));
        };
        let Pat::Ident(id) = &*p.pat else {
            return Err(Error::new(p.pat.span(), "expected an identifier"));
        };
        args.push((id.ident.clone(), (*p.ty).clone()));
    }
    Ok(Ix { tag, name: f.sig.ident.clone(), accounts, args })
}

fn derives(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().filter(|a| a.path().is_ident("derive")).any(|a| {
        a.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
            .is_ok_and(|ps| ps.iter().any(|p| p.segments.last().is_some_and(|s| s.ident == name)))
    })
}

fn builder(ix: &Ix, accounts_of: &std::collections::HashMap<String, Vec<Ident>>) -> Tokens {
    let k = krate();
    let Ix { tag, name, accounts, args } = ix;
    let (params, ids, specs) = match accounts {
        Some(t) => {
            let key = match t {
                Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                _ => None,
            };
            let specs = quote!(<#t as #k::Accounts>::SPECS);
            match key.and_then(|key| accounts_of.get(&key)) {
                Some(ps) => {
                    (
                        quote!(#( #ps: impl ::core::convert::Into<#k::Id>, )*),
                        quote!(&[ #( ::core::convert::Into::<#k::Id>::into(#ps) ),* ]),
                        specs,
                    )
                }
                None => {
                    let p = if args.iter().any(|(a, _)| a == "accounts") { format_ident!("accounts_") } else { format_ident!("accounts") };
                    (quote!(#p: [#k::Id; #specs.len()],), quote!(&#p), specs)
                }
            }
        }
        None => (quote!(), quote!(&[]), quote!(&[])),
    };
    let arg_params = args.iter().map(|(a, t)| if is_id(t) { quote!(#a: impl ::core::convert::Into<#k::Id>) } else { quote!(#a: #t) });
    let converts = args.iter().filter(|(_, t)| is_id(t)).map(|(a, _)| quote!(let #a: #k::Id = ::core::convert::Into::into(#a);));
    let encoded = args.iter().map(|(a, t)| quote!(<#t as #k::Field>::encoded(&#a)));
    let doc = format!("Builds the `{name}` instruction: its account IDs in order, then its arguments.");
    quote! {
        #[doc = #doc]
        pub fn #name(#params #( #arg_params ),*) -> #k::client::Instruction {
            #( #converts )*
            #k::client::Instruction::new(#tag, #specs, #ids, &[ #( #encoded ),* ])
        }
    }
}

fn cpi_builder(ix: &Ix, accounts_of: &std::collections::HashMap<String, Vec<Ident>>) -> Tokens {
    let k = krate();
    let Ix { tag, name, accounts, args } = ix;
    let (params, metas_expr) = match accounts {
        Some(t) => {
            let key = match t {
                Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                _ => None,
            };
            let specs = quote!(<#t as #k::Accounts>::SPECS);
            match key.and_then(|key| accounts_of.get(&key)) {
                Some(ps) => {
                    let p_idents: Vec<_> = ps.iter().map(|p| format_ident!("__acc_{p}")).collect();
                    let entries = p_idents.iter().enumerate().map(|(i, p)| {
                        quote!((#p, #specs[#i].writable))
                    });
                    (
                        quote!(#( #p_idents: #k::Acc, )*),
                        quote!(&[ #( #entries ),* ]),
                    )
                }
                None => (
                    quote!(__accounts: [#k::Acc; #specs.len()],),
                    quote!(&{
                        let mut __m = [(#k::Acc(0), false); #specs.len()];
                        let mut __i = 0;
                        while __i < #specs.len() {
                            __m[__i] = (__accounts[__i], #specs[__i].writable);
                            __i += 1;
                        }
                        __m
                    }),
                ),
            }
        }
        None => (quote!(), quote!(&[])),
    };
    let arg_idents: Vec<_> = args.iter().map(|(a, _)| format_ident!("__arg_{a}")).collect();
    let arg_params = arg_idents.iter().zip(args.iter()).map(|(id, (_, t))| quote!(#id: #t,));
    let encoded = arg_idents.iter().zip(args.iter()).map(|(id, (_, t))| quote!(<#t as #k::Field>::encoded(&#id)));
    let doc = format!("Invokes `{name}` via CPI (usable inside wasm32 contracts without heap allocation).");
    quote! {
        #[doc = #doc]
        pub fn #name(
            __ctx: &#k::Ctx,
            __program: #k::Acc,
            #params
            #( #arg_params )*
            __pda_signers: &[&[&[u8]]],
        ) -> #k::Result {
            __ctx.invoke_parts(__program, #metas_expr, #tag, &[ #( #encoded ),* ], __pda_signers)
        }
    }
}

fn expand_program(mut item: ItemMod) -> Result<Tokens> {
    let k = krate();
    let Some((_, items)) = &mut item.content else {
        return Err(Error::new(item.span(), "#[program] needs an inline module"));
    };
    let mut ixs = Vec::new();
    let mut events = Vec::new();
    let mut errors = Vec::new();
    let mut states = Vec::new();
    let mut accounts_of = std::collections::HashMap::new();
    let mut ix_args_of: std::collections::HashMap<String, Vec<Ident>> = std::collections::HashMap::new();
    let mut has_close_of: std::collections::HashSet<String> = std::collections::HashSet::new();
    for it in items.iter_mut() {
        match it {
            Item::Struct(s) if derives(&s.attrs, "Accounts") => {
                accounts_of.insert(s.ident.to_string(), named_fields(s)?.into_iter().map(|(f, _)| f).collect::<Vec<_>>());
                let extra = parse_instruction_args(&s.attrs)?;
                if !extra.is_empty() {
                    ix_args_of.insert(s.ident.to_string(), extra.into_iter().map(|a| a.ident).collect());
                }
                if let Fields::Named(fs) = &s.fields {
                    let mut uses_close = false;
                    for f in &fs.named {
                        for a in f.attrs.iter().filter(|a| a.path().is_ident("account")) {
                            if let Ok(rules) = a.parse_args_with(Punctuated::<Rule, Token![,]>::parse_terminated)
                                && rules.iter().any(|r| matches!(r, Rule::Close(_) | Rule::CloseWithdraw(_)))
                            {
                                uses_close = true;
                            }
                        }
                    }
                    if uses_close {
                        has_close_of.insert(s.ident.to_string());
                    }
                }
            }
            Item::Fn(f) if matches!(f.vis, syn::Visibility::Public(_)) => {
                let n = ixs.len();
                ixs.push(instruction(f, n)?);
            }
            Item::Struct(s) if has_attr(&s.attrs, "event") => {
                let a = find_attr(&s.attrs, "event").unwrap();
                let args = if matches!(a.meta, syn::Meta::Path(_)) { EventArgs::default() } else { a.parse_args()? };
                let name = event_name(s, &args);
                let fields: Vec<_> = named_fields(s)?
                    .iter()
                    .map(|(f, t)| {
                        let n = f.to_string();
                        let ty = idl_ty(t);
                        quote!(#k::idl::Field { name: #n, ty: #ty })
                    })
                    .collect();
                events.push(quote!(#k::idl::EventSpec { name: #name, fields: &[ #( #fields ),* ] }));
            }
            Item::Struct(s) if has_attr(&s.attrs, "state") => {
                let n = &s.ident;
                states.push(quote!(&[::core::option::Option::Some(<#n as #k::State>::SPEC)]));
            }
            Item::Enum(e) if has_attr(&e.attrs, "error_code") => {
                let en = &e.ident;
                for v in &e.variants {
                    let vn = &v.ident;
                    let label = snake(&vn.to_string()).to_ascii_uppercase();
                    errors.push(
                        quote!(#k::idl::ErrorSpec { name: #label, code: #k::Error::custom(#en::#vn as u16).code() }),
                    );
                }
            }
            _ => {}
        }
    }

    let arms = ixs.iter().map(|ix| {
        let Ix { tag, name, accounts, args } = ix;
        let ids: Vec<_> = args.iter().map(|(i, _)| format_ident!("__{}", i)).collect();
        let tys = args.iter().map(|(_, t)| t);
        let call = match accounts {
            Some(t) => {
                let key = match t {
                    Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                let load_call = match key.as_deref().and_then(|k_name| ix_args_of.get(k_name)) {
                    Some(req_args) => {
                        let pass: Vec<_> = req_args.iter().map(|id| format_ident!("__{}", id)).collect();
                        quote!(<#t>::__bombyx_load_with_args(__ctx, __accounts.as_mut_ptr() #( , #pass )*)?;)
                    }
                    None => quote!(<#t as #k::Accounts>::load_into(__ctx, __accounts.as_mut_ptr())?;),
                };
                let needs_finalize = key.as_ref().is_some_and(|k_name| has_close_of.contains(k_name));
                let body = if needs_finalize {
                    quote! {
                        let mut __res = #name(__ctx, __accounts.assume_init_mut() #( , #ids )*);
                        if __res.is_ok() {
                            __res = <#t as #k::FinalizeAccounts>::finalize(__accounts.assume_init_mut(), __ctx);
                        }
                        __accounts.assume_init_drop();
                        __res
                    }
                } else {
                    quote! {
                        let __res = #name(__ctx, __accounts.assume_init_mut() #( , #ids )*);
                        __accounts.assume_init_drop();
                        __res
                    }
                };
                quote! {
                    let mut __accounts = ::core::mem::MaybeUninit::<#t>::uninit();
                    // SAFETY: `load_into` initializes the accounts when it succeeds; they are dropped once, after the handler.
                    unsafe {
                        #load_call
                        #body
                    }
                }
            }
            None => quote! {
                #name(__ctx #( , #ids )*)
            },
        };
        quote! {
            #tag => {
                #(
                    let mut #ids = ::core::mem::MaybeUninit::<#tys>::uninit();
                    // SAFETY: `decode_into` initializes the value when it succeeds.
                    let #ids = unsafe {
                        <#tys as #k::Field>::decode_into(&mut __r, #ids.as_mut_ptr())?;
                        #ids.assume_init()
                    };
                )*
                __r.finish()?;
                #call
            }
        }
    });
    let states: Vec<_> = ixs
        .iter()
        .filter_map(|ix| ix.accounts.as_ref().map(|t| quote!(<#t as #k::Accounts>::STATES)))
        .chain(states)
        .collect();
    let specs = ixs.iter().map(|ix| {
        let Ix { tag, name, accounts, args } = ix;
        let label = name.to_string();
        let specs_of = match accounts {
            Some(t) => quote!(<#t as #k::Accounts>::SPECS),
            None => quote!(&[]),
        };
        let fields = args.iter().map(|(i, t)| {
            let n = i.to_string();
            let ty = idl_ty(t);
            quote!(#k::idl::Field { name: #n, ty: #ty })
        });
        quote! {
            #k::idl::InstructionSpec {
                tag: #tag,
                name: #label,
                accounts: #specs_of,
                args: &[ #( #fields ),* ],
            }
        }
    });

    let builders: Vec<_> = ixs.iter().map(|ix| builder(ix, &accounts_of)).collect();
    let cpi_builders: Vec<_> = ixs.iter().map(|ix| cpi_builder(ix, &accounts_of)).collect();
    let generated: Tokens = quote! {
        #[doc(hidden)]
        #[allow(unused_mut)]
        pub fn __bombyx_dispatch(__ctx: &#k::Ctx, __input: &[u8]) -> #k::Result {
            let mut __r = #k::Reader::new(__input);
            match __r.u8()? {
                #( #arms )*
                _ => ::core::result::Result::Err(#k::Error::BAD_INSTRUCTION),
            }
        }

        #[cfg(target_arch = "wasm32")]
        #k::entrypoint!(__bombyx_dispatch);

        const __BOMBYX_IDL_DESC: #k::idl::Idl = #k::idl::Idl {
            name: ::core::env!("CARGO_PKG_NAME"),
            version: ::core::env!("CARGO_PKG_VERSION"),
            instructions: &[ #( #specs ),* ],
            states: &[ #( #states ),* ],
            events: &[ #( #events ),* ],
            errors: &[ #( #errors ),* ],
        };
        const __BOMBYX_IDL_LEN: usize = #k::idl::checked_len(&__BOMBYX_IDL_DESC);
        const __BOMBYX_IDL_BYTES: [u8; __BOMBYX_IDL_LEN] = #k::idl::json(&__BOMBYX_IDL_DESC);

        /// This contract's IDL (canonical JSON).
        pub const IDL: &str = match ::core::str::from_utf8(&__BOMBYX_IDL_BYTES) {
            ::core::result::Result::Ok(s) => s,
            ::core::result::Result::Err(_) => ::core::panic!("IDL is not UTF-8"),
        };

        #[cfg(target_arch = "wasm32")]
        #[unsafe(link_section = "bombyx.idl")]
        static __BOMBYX_IDL_SECTION: [u8; __BOMBYX_IDL_LEN] = __BOMBYX_IDL_BYTES;

        /// Cross-program invocation helpers usable inside wasm32 contracts.
        #[allow(clippy::too_many_arguments, unused_imports, dead_code)]
        pub mod cpi {
            use super::*;
            #( #cpi_builders )*
        }

        /// Instruction builders for tests and clients (not compiled into the contract).
        #[cfg(not(target_arch = "wasm32"))]
        #[allow(clippy::too_many_arguments, unused_imports)]
        pub mod ix {
            use super::*;
            #( #builders )*
        }
    };
    items.push(Item::Verbatim(generated));
    let (vis, module) = (&item.vis, &item.ident);
    Ok(quote! {
        #item

        #[allow(unused_imports)]
        #vis use self::#module::*;
    })
}
