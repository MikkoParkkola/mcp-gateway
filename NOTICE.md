# NOTICE — MIT grants in earlier releases

mcp-gateway is licensed under the PolyForm Noncommercial License 1.0.0 (see
[`LICENSES.md`](LICENSES.md)). Two earlier sets of releases distributed code
under the MIT License. This notice records exactly what was granted in which
releases, and what that means now.

**Rights already granted under MIT are not revoked.** The MIT License is
irrevocable and perpetual for copies already distributed. Nothing in the
current licensing changes the terms on which you received an earlier release.

## Versions 3.0.0 through 3.2.1 — MIT at the package level

Versions **3.0.0 through 3.2.1** were published with package metadata and
artifacts indicating the **MIT License** for the whole distribution. If you
obtained mcp-gateway 3.0.0–3.2.1 under MIT, your rights to **those exact
artifacts, as distributed in those versions,** are unchanged. You may continue
to use, modify, and combine that code under MIT, and combining it with other
work does not retroactively change its license.

Versions 3.0.0–3.2.1 are **deprecated** and are provided **AS IS**, without
warranty, support, security updates, or maintenance. As part of the v3.3.0
release they were withdrawn from active distribution channels where possible
(crates.io yank, deprecation notices on npm and Homebrew, container tag
deprecation) so that new installs resolve to the current release. They are no
longer the recommended or supported versions.

## Version 3.3.0 onward in the 3.x line — MIT headers on a core file set

Beginning with version **3.3.0**, mcp-gateway used a mixed, per-file licensing
model: the repository default was PolyForm Noncommercial 1.0.0, and a small
**MIT core** of generic building blocks carried
`// SPDX-License-Identifier: MIT` in each file's header. That model applied to
every 3.x release from 3.3.0 onward. The core file set is listed under
"MIT core (the entire open surface)" in
[`docs/adr/ADR-011-license-nc-default-flip.md`](docs/adr/ADR-011-license-nc-default-flip.md);
the `.mit-core-allowlist` file that enumerated it was removed in 4.0.0.

The MIT grant on those files is a per-file grant, not a package-level one: it
covers the specific files that carried an MIT header **as distributed in the
release you received**, and not the rest of that release, which was already
Noncommercial. Those files stay MIT for their recipients. You may continue to
use, modify, and combine them under MIT.

This is narrower than the 3.0.0–3.2.1 grant, where the package as a whole was
labeled MIT.

## Version 4.0.0 onward — a single license, no MIT core

From **4.0.0** onward there is no MIT core. Every first-party file in the
repository carries
`// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`, including the files
that were MIT in the 3.x line. Commercial use outside the free noncommercial
and nonprofit permissions requires a commercial license — see
[`COMMERCIAL.md`](COMMERCIAL.md).

`LICENSE-MIT` remains in the tree because it is the license text those earlier
grants refer to. It does not license anything in the current tree.

## Which license applies to the copy you have

The releases are the boundary, and the 3.x and 4.x lines were maintained in
parallel for a period, so a release date does not settle it. **Check the header
in the copy you actually received.** A file that carries
`// SPDX-License-Identifier: MIT` in the artifact you obtained is MIT for that
copy; a file that carries
`// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0` is Noncommercial. For
3.0.0–3.2.1, where the grant was made in the package metadata rather than in
file headers, the package metadata of the artifact you received governs.

See [`LICENSES.md`](LICENSES.md) for the current model.

## Services in the demo

`mcp-gateway demo` contains descriptions of public services, made from the interface descriptions that these services publish. This section gives their credits and licences. The descriptions were changed: operations were selected, texts rearranged or shortened, and names, limits and credits added.

mcp-gateway is an independent project. None of these services endorses it or is responsible for it. The demo passes a service's answers on to you; it may shorten a long answer and then says so. What it passes on is not an official statement of the service, and an answer it has changed must not be presented as one. Do not rely on it for decisions about safety, such as in aviation or severe weather.

The licence of the returned data can differ from the licence of the description. Check it before you reuse the data.

| Service | Licence of the description | Returned data | Credit |
|---|---|---|---|
| [AviationWeather.gov](https://aviationweather.gov/data/api/), US National Weather Service | [public domain](https://www.weather.gov/disclaimer) | the same | none required |
| [api.weather.gov](https://api.weather.gov), US National Weather Service | [public domain](https://www.weather.gov/disclaimer) | the same | none required |
| [MSC GeoMet](https://api.weather.gc.ca), Environment and Climate Change Canada | [Data Server End-use Licence](https://eccc-msc.github.io/open-data/licence/readme_en/) | the same; answers are never shortened | Contains information licenced under the Data Server End-use Licence of Environment and Climate Change Canada. |
| [Digitraffic](https://www.digitraffic.fi/en/terms-of-service/) road, rail and marine, Fintraffic | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | the same | Source: Fintraffic / digitraffic.fi, license CC 4.0 BY, https://creativecommons.org/licenses/by/4.0/ |
| [Kadastrale Kaart](https://api.pdok.nl/kadaster/brk-kadastrale-kaart/ogc/v1), Kadaster / PDOK | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | the same | Source: Kadastrale Kaart, Kadaster / PDOK, CC BY 4.0, https://creativecommons.org/licenses/by/4.0/ |
| [CBS Gebiedsindelingen](https://api.pdok.nl/cbs/gebiedsindelingen/ogc/v1), CBS / PDOK | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | the same | Source: CBS Gebiedsindelingen, CBS / PDOK, CC BY 4.0, https://creativecommons.org/licenses/by/4.0/ |
| [BGT](https://api.pdok.nl/kadaster/bgt/ogc/v1), Kadaster / PDOK | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) | the same | Source: BGT, Kadaster / PDOK, CC0 1.0 |
| [Proteins API](https://www.ebi.ac.uk/proteins/api/), EMBL-EBI | [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) | UniProt data: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); other data on its owners' terms | Source: UniProt, CC BY 4.0, https://creativecommons.org/licenses/by/4.0/, through EMBL-EBI |
| [Ontology Lookup Service](https://www.ebi.ac.uk/ols4/), EMBL-EBI | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) | each ontology's own; see the [terms of use](https://www.ebi.ac.uk/about/terms-of-use/) | Source: EMBL-EBI |
| [DataCite](https://support.datacite.org) | MIT, text below | [CC0 1.0](https://support.datacite.org/docs/datacite-data-file-use-policy); not DataCite's name and logos | Source: DataCite, metadata CC0 1.0 |
| [crates.io](https://crates.io), the Rust project | MIT or Apache 2.0; used here under MIT, text below | no licence stated; see the [data access policy](https://crates.io/data-access) | Source: crates.io |
| [GitHub REST API](https://github.com/github/rest-api-description) | MIT, text below | belongs to its authors, under each repository's licence | Source: GitHub; the content belongs to its authors |
| [PokéAPI](https://pokeapi.co) | BSD 3-Clause, text below | the same; Pokémon names are trademarks of Nintendo | Source: PokéAPI; Pokémon names are trademarks of Nintendo |
| [USGS Water Data](https://api.waterdata.usgs.gov), U.S. Geological Survey | [public domain](https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits) | the same | Source: U.S. Geological Survey |

### MIT License

- DataCite: Copyright (c) 2017 DataCite ([source](https://raw.githubusercontent.com/datacite/lupo/master/LICENSE))
- crates.io: Copyright (c) 2014 The Rust Project Developers ([source](https://raw.githubusercontent.com/rust-lang/crates.io/main/LICENSE-MIT))
- GitHub REST API: Copyright (c) 2020 GitHub ([source](https://raw.githubusercontent.com/github/rest-api-description/main/LICENSE.md))

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### BSD 3-Clause License, PokéAPI

[Source](https://raw.githubusercontent.com/PokeAPI/pokeapi/master/LICENSE.md)

```text
Copyright (c) © 2013–2023 Paul Hallett and PokéAPI contributors (https://github.com/PokeAPI/pokeapi#contributing). Pokémon and Pokémon character names are trademarks of Nintendo.

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

* Neither the name of PokéAPI nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Apache License 2.0, Proteins API

[Source](https://www.apache.org/licenses/LICENSE-2.0.txt)

```text
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```
