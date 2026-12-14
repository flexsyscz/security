<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Nextras\Orm\Repository\Repository;


/**
 * @extends Repository<LegacyNote>
 */
final class LegacyNotesRepository extends Repository
{
	public static function getEntityClassNames(): array
	{
		return [LegacyNote::class];
	}
}
