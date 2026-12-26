/**
 * The API surface of the package: every declaration its entry point,
 * src/index.ts, exports, as text. An interface or a class is given member by
 * member (`Violation.originalValueStart`), so a field that one release adds is
 * one entry more. Private and protected class members are left out, and so
 * are comments: the surface is what a caller can write against.
 *
 * src/__tests__/patch-surface.test.ts compares the surface of this tree with
 * the one recorded for 2.3.0 in fixtures/api-surface-2.3.0.json.
 */

import { join } from 'path';
import * as ts from 'typescript';

export type ApiSurface = Record<string, string>;

const TYPE_FLAGS = ts.TypeFormatFlags.NoTruncation | ts.TypeFormatFlags.UseFullyQualifiedType;

/** Source text on one line, without the comments inside it. */
function oneLine(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/^\s*\/\/.*$/gm, ' ')
    .replace(/\s+/g, ' ')
    .replace(/[;,]$/, '')
    .trim();
}

function isHidden(member: ts.Node): boolean {
  if (ts.isPropertyDeclaration(member) || ts.isMethodDeclaration(member) || ts.isAccessor(member)) {
    if (ts.isPrivateIdentifier(member.name)) return true;
  }
  const flags = ts.getCombinedModifierFlags(member as ts.Declaration);
  return (flags & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)) !== 0;
}

/** The surface of the package whose sources are under `root`/src. */
export function apiSurface(root: string): ApiSurface {
  const entry = join(root, 'src', 'index.ts');
  const program = ts.createProgram([entry], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.CommonJS,
    moduleResolution: ts.ModuleResolutionKind.Node10,
    lib: ['lib.es2022.d.ts'],
    strict: true,
    esModuleInterop: true,
    skipLibCheck: true,
    resolveJsonModule: true,
    noEmit: true,
  });
  const checker = program.getTypeChecker();
  const source = program.getSourceFile(entry);
  const module = source && checker.getSymbolAtLocation(source);
  if (!module) throw new Error(`${entry} is not a module the compiler can read`);

  const surface: ApiSurface = {};
  const add = (key: string, text: string): void => {
    // Overloads and merged declarations share a name: each keeps its text.
    surface[key] = key in surface ? `${surface[key]} | ${text}` : text;
  };
  const parameters = (decl: ts.SignatureDeclaration): string =>
    `(${decl.parameters.map((p) => oneLine(p.getText())).join(', ')})`;
  const signature = (decl: ts.SignatureDeclaration): string => {
    const sig = checker.getSignatureFromDeclaration(decl);
    const returned = sig ? checker.typeToString(checker.getReturnTypeOfSignature(sig), decl, TYPE_FLAGS) : 'unknown';
    return `${parameters(decl)}: ${returned}`;
  };
  const typeAt = (node: ts.Node): string => checker.typeToString(checker.getTypeAtLocation(node), node, TYPE_FLAGS);

  for (const exported of checker.getExportsOfModule(module)) {
    const symbol = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    const name = exported.getName();
    for (const decl of symbol.getDeclarations() ?? []) {
      if (ts.isInterfaceDeclaration(decl)) {
        for (const member of decl.members) {
          const memberName = member.name ? member.name.getText() : oneLine(member.getText());
          add(`${name}.${memberName}`, oneLine(member.getText()));
        }
      } else if (ts.isTypeAliasDeclaration(decl)) {
        add(name, oneLine(decl.type.getText()));
      } else if (ts.isFunctionDeclaration(decl)) {
        add(`${name}()`, signature(decl));
      } else if (ts.isVariableDeclaration(decl)) {
        add(name, typeAt(decl.name));
      } else if (ts.isClassDeclaration(decl)) {
        for (const member of decl.members) {
          if (isHidden(member)) continue;
          const prefix = ts.getCombinedModifierFlags(member as ts.Declaration) & ts.ModifierFlags.Static ? 'static ' : '';
          if (ts.isConstructorDeclaration(member)) {
            add(`new ${name}()`, parameters(member));
          } else if (ts.isMethodDeclaration(member)) {
            add(`${prefix}${name}.${member.name.getText()}()`, signature(member));
          } else if (ts.isPropertyDeclaration(member) || ts.isGetAccessorDeclaration(member)) {
            add(`${prefix}${name}.${member.name.getText()}`, typeAt(member.name));
          }
        }
      } else {
        add(name, oneLine(decl.getText()));
      }
    }
  }
  return Object.fromEntries(Object.entries(surface).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}
