import type { HTMLAttributes } from "react";
import styles from "./Skeleton.module.css";

interface SkeletonProps extends HTMLAttributes<HTMLDivElement> {
  width?: string;
  height?: string;
}

export function Skeleton({
  className,
  width,
  height,
  style,
  ...rest
}: SkeletonProps) {
  const classes = className
    ? `${styles.skeleton} ${className}`
    : styles.skeleton;
  return (
    <div
      className={classes}
      aria-hidden="true"
      style={{ width, height, ...style }}
      {...rest}
    />
  );
}
