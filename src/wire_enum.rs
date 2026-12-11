// Named protocol values keep their original spelling when a newer server extends an enum.
macro_rules! wire_enum {
    ($(#[$meta:meta])* pub enum $name:ident {
        $($(#[$variant_meta:meta])* $variant:ident => $wire:literal),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        #[non_exhaustive]
        pub enum $name<'a> {
            $($(#[$variant_meta])* $variant,)+
            /// A value introduced by another Rex version.
            Unknown(&'a str),
        }

        impl<'a> $name<'a> {
            /// The spelling used by Rex.
            #[must_use]
            pub const fn as_str(self) -> &'a str {
                match self { $(Self::$variant => $wire,)+ Self::Unknown(name) => name }
            }
        }

        impl<'a> From<&'a str> for $name<'a> {
            fn from(name: &'a str) -> Self {
                match name { $($wire => Self::$variant,)+ name => Self::Unknown(name) }
            }
        }

        impl std::fmt::Display for $name<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl<'de: 'a, 'a> serde::Deserialize<'de> for $name<'a> {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                <&'a str as serde::Deserialize>::deserialize(deserializer).map(Self::from)
            }
        }
    };
}
