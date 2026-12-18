import type { AnchorHTMLAttributes, ButtonHTMLAttributes, ReactNode } from "react";
import { Link } from "react-router-dom";
import { Spinner } from "./Spinner";
import styles from "./Button.module.css";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
export type ButtonSize = "md" | "lg";

interface SharedProps {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  children: ReactNode;
  className?: string;
}

type ButtonAsButton = SharedProps &
  Omit<ButtonHTMLAttributes<HTMLButtonElement>, keyof SharedProps> & {
    as?: "button";
    href?: never;
    to?: never;
  };

type ButtonAsAnchor = SharedProps &
  Omit<AnchorHTMLAttributes<HTMLAnchorElement>, keyof SharedProps> & {
    as?: "a";
    href: string;
    to?: never;
  };

type ButtonAsLink = SharedProps &
  Omit<AnchorHTMLAttributes<HTMLAnchorElement>, keyof SharedProps> & {
    as: "link";
    to: string;
    href?: never;
  };

export type ButtonProps = ButtonAsButton | ButtonAsAnchor | ButtonAsLink;

export function Button(props: ButtonProps) {
  const {
    variant = "primary",
    size = "md",
    loading = false,
    children,
    className,
    ...rest
  } = props;

  const classes = [styles.button, styles[variant], styles[size], className]
    .filter(Boolean)
    .join(" ");

  const inner = (
    <>
      <span className={loading ? styles.contentHidden : undefined}>
        {children}
      </span>
      {loading && (
        <span className={styles.spinnerWrap}>
          <Spinner />
        </span>
      )}
    </>
  );

  if (props.as === "link") {
    const { to, ...linkRest } = rest as Omit<
      ButtonAsLink,
      keyof SharedProps | "as"
    >;
    return (
      <Link className={classes} to={to} {...linkRest}>
        {inner}
      </Link>
    );
  }

  if (props.as === "a" || props.href !== undefined) {
    const { href, ...anchorRest } = rest as Omit<
      ButtonAsAnchor,
      keyof SharedProps | "as"
    >;
    return (
      <a className={classes} href={href} {...anchorRest}>
        {inner}
      </a>
    );
  }

  const {
    disabled,
    onClick,
    type = "button",
    ...buttonRest
  } = rest as Omit<ButtonAsButton, keyof SharedProps | "as">;

  const isDisabled = Boolean(disabled || loading);

  return (
    <button
      type={type}
      className={classes}
      disabled={isDisabled}
      aria-busy={loading || undefined}
      onClick={(e) => {
        if (isDisabled) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
      {...buttonRest}
    >
      {inner}
    </button>
  );
}
